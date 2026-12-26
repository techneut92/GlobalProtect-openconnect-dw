//! The loop around the core: it waits, tells the core what happened, and does
//! what the core asks (design §2.3, §2.7).

use std::{
  collections::HashMap,
  future::pending,
  io,
  net::{SocketAddr, ToSocketAddrs as _},
  sync::Arc,
  time::Duration,
};

use gpst_core::{
  Action, ConnId, Core, CoreConfig, End, Event, Input, Level, Line, Rng, RngError, TaskId,
  core::{NetError, ScriptReason, ScriptStatus},
};
use log::debug;
use tokio::{
  sync::{
    Notify,
    mpsc::{self, UnboundedReceiver},
    oneshot,
  },
  task::{JoinSet, spawn_blocking, yield_now},
  time::timeout,
};
use tunnel_types::{PeerCertRejection, VpnSessionInfo};

#[cfg(unix)]
use crate::uplink;
use crate::{
  clock,
  conn::{self, Connection, Way},
  hip::Wrapper,
  hooks::{Resolve, TestHooks},
  script::{self, Env, Program},
  shared::{Command, Shared},
  spec::Target,
  tls::Tls,
  tun::Tun,
  udp::Udp,
};

/// How many results wait for the core. With the bytes of one read each, this
/// bounds what a fast gateway has here.
const RESULTS: usize = 8;
/// How many packets of one socket are handled before the others get a turn.
const BATCH: usize = 64;
/// How many packets wait in a tun device of Linux at most.
const IN_THE_DEVICE: usize = 500;
/// How long the end waits for a child that was killed.
const KILLED: Duration = Duration::from_secs(1);
/// The name of an injected device.
const INJECTED: &str = "injected";

pub type OnConnected = Box<dyn FnOnce(VpnSessionInfo) + Send + Sync>;

pub struct Driver<'a> {
  core: Core,
  shared: &'a Shared,
  tls: Arc<Tls>,
  target: &'a Target,
  hip: Option<Arc<Wrapper>>,
  hip_output: usize,
  /// For a proxy.
  user_agent: Arc<str>,
  hooks: &'a TestHooks,
  on_connected: Option<OnConnected>,
  end: Option<End>,

  results: mpsc::Sender<Input>,
  inbox: mpsc::Receiver<Input>,
  /// A connection that was full has room.
  room: Arc<Notify>,
  connections: HashMap<ConnId, Connection>,
  /// Each run of the HIP wrapper stops when its sender goes.
  wrappers: HashMap<TaskId, oneshot::Sender<()>>,
  runs: JoinSet<()>,
  udp: Option<Udp>,
  tun: Option<Tun>,
  program: Option<Program>,
  program_ended: bool,
  /// The environment of a program, from the script that comes before it.
  env: Env,
}

enum Wake {
  Command(Option<Command>),
  Result(Input),
  Deadline,
  Datagrams,
  UdpRoom,
  Packets,
  TunRoom,
  ConnectionRoom,
  ProgramEnded,
}

/// The system's random numbers.
struct SystemRng;

impl Rng for SystemRng {
  fn fill(&mut self, out: &mut [u8]) -> Result<(), RngError> {
    getrandom::fill(out).map_err(|_| RngError)
  }
}

impl<'a> Driver<'a> {
  pub fn new(
    config: CoreConfig,
    tls: Tls,
    target: &'a Target,
    hip: Option<Wrapper>,
    hooks: &'a TestHooks,
    shared: &'a Shared,
    on_connected: OnConnected,
  ) -> Driver<'a> {
    let (results, inbox) = mpsc::channel(RESULTS);
    Driver {
      hip_output: config.limits.hip_output,
      user_agent: config.user_agent.as_str().into(),
      core: Core::new(config, Box::new(SystemRng)),
      shared,
      tls: Arc::new(tls),
      target,
      hip: hip.map(Arc::new),
      hooks,
      on_connected: Some(on_connected),
      end: None,
      results,
      inbox,
      room: Arc::default(),
      connections: HashMap::new(),
      wrappers: HashMap::new(),
      runs: JoinSet::new(),
      udp: None,
      tun: None,
      program: None,
      program_ended: false,
      env: Env::new(),
    }
  }

  /// Runs the attempt to its end. Then no child, connection or socket of it
  /// is left.
  pub async fn run(mut self, mut commands: UnboundedReceiver<Command>) -> End {
    self.tell(Input::Start { unix: clock::unix() });
    let end = loop {
      self.shared.set_counters(self.core.counters());
      if let Some(end) = self.end.take() {
        break end;
      }
      let wake = self.wait(&mut commands).await;
      if self.wake(wake) {
        yield_now().await;
      }
    };
    self.finish().await;
    if let Some(rejection) = &end.rejected {
      self.shared.set_rejection(PeerCertRejection {
        pin: rejection.pin.clone(),
        reason: rejection.reason.clone(),
      });
    }
    if let Some(reason) = &end.unsupported {
      self.shared.set_unsupported(reason.clone());
    }
    end
  }

  async fn wait(&mut self, commands: &mut UnboundedReceiver<Command>) -> Wake {
    let reads_data = self.core.accepts_data();
    let tunnel = self.core.tunnel_conn();
    for (conn, connection) in &self.connections {
      connection.set_reads(reads_data || Some(*conn) != tunnel);
    }
    let reads_tun = self.reads_tun();
    let deadline = self.core.poll_deadline();
    let (udp, tun) = (self.udp.as_ref(), self.tun.as_ref());
    let program = self.program.as_ref().filter(|_| !self.program_ended);
    // Whichever is ready, in random order, so that none starves another.
    tokio::select! {
      command = commands.recv() => Wake::Command(command),
      Some(input) = self.inbox.recv() => Wake::Result(input),
      () = clock::sleep_until(deadline) => Wake::Deadline,
      () = opt(udp, Udp::readable), if reads_data => Wake::Datagrams,
      () = opt(udp, Udp::room) => Wake::UdpRoom,
      () = opt(tun, Tun::readable), if reads_tun => Wake::Packets,
      () = opt(tun, Tun::room) => Wake::TunRoom,
      () = self.room.notified() => Wake::ConnectionRoom,
      () = opt(program, Program::ended) => Wake::ProgramEnded,
    }
  }

  /// Whether the core takes packets, and what carries them has room (design
  /// §2.7, rule 6).
  fn reads_tun(&self) -> bool {
    let full = || {
      let tunnel = self.core.tunnel_conn();
      let connection = tunnel.and_then(|conn| self.connections.get(&conn));
      connection.is_some_and(Connection::is_full) || self.udp.as_ref().is_some_and(Udp::holds)
    };
    self.core.accepts_tun() && !full()
  }

  /// Handles what `wait` gave. True when there may be more of the same, and
  /// the connections get their turn first.
  fn wake(&mut self, wake: Wake) -> bool {
    match wake {
      Wake::Command(Some(Command::Cancel) | None) => self.tell(Input::Cancel),
      Wake::Command(Some(Command::Pause)) => self.tell(Input::Pause),
      Wake::Result(input) => {
        if matches!(input, Input::ScriptDone { .. }) {
          self.empty_tun();
        }
        self.tell(input);
      }
      Wake::Deadline => self.tell(Input::Tick),
      Wake::Datagrams => return self.receive(),
      Wake::Packets => return self.read_tun(),
      Wake::UdpRoom => {
        if let Some(udp) = &mut self.udp {
          udp.flush();
        }
      }
      Wake::TunRoom => {
        let flushed = self.tun.as_mut().map(Tun::flush);
        if let Some(Err(error)) = flushed {
          let gone = self.tun_gone(&error);
          self.tell(gone);
        }
      }
      // The next `wait` reads the tun again.
      Wake::ConnectionRoom => {}
      Wake::ProgramEnded => {
        let exited = self.program_exited();
        self.tell(exited);
      }
    }
    false
  }

  fn receive(&mut self) -> bool {
    for _ in 0..BATCH {
      if self.end.is_some() || !self.core.accepts_data() {
        return false;
      }
      let Some(udp) = &mut self.udp else { return false };
      let socket = udp.id;
      match udp.receive() {
        Some(Ok(datagram)) => self.tell(Input::Udp { socket, datagram }),
        Some(Err(error)) => self.tell(Input::UdpError {
          socket,
          error: net_error(&error),
        }),
        None => return false,
      }
    }
    true
  }

  fn read_tun(&mut self) -> bool {
    for _ in 0..BATCH {
      if self.end.is_some() || !self.reads_tun() {
        return false;
      }
      let Some(tun) = &mut self.tun else { return false };
      match tun.read() {
        Ok(Some(packet)) => self.tell(Input::Tun(packet)),
        Ok(None) => return false,
        Err(error) => {
          let gone = self.tun_gone(&error);
          self.tell(gone);
          return false;
        }
      }
    }
    true
  }

  /// Reads what came before a script was done, so that the core does not take
  /// it for something later (design §2.7, rule 6).
  fn empty_tun(&mut self) {
    for _ in 0..IN_THE_DEVICE.div_ceil(BATCH) {
      if !self.read_tun() {
        return;
      }
    }
  }

  /// Lets go of a tun that `error` says is gone, and gives what the core is
  /// told of it. The end of a program often shows here first.
  fn tun_gone(&mut self, error: &io::Error) -> Input {
    if let Target::Program(_) = self.target {
      return self.program_exited();
    }
    self.tun = None;
    Input::TunFailed {
      error: error.to_string(),
    }
  }

  fn program_exited(&mut self) -> Input {
    self.tun = None;
    // Its group is still to be ended, see `finish`.
    self.program_ended = true;
    Input::TunProgramExited
  }

  /// Hands `input` to the core, and does all it then asks for, in order.
  fn tell(&mut self, input: Input) {
    self.core.handle(clock::now(), input);
    while self.end.is_none()
      && let Some(action) = self.core.poll_action()
    {
      if let Some(result) = self.act(action) {
        // Told before the next action is taken: the core counts on it.
        self.core.handle(clock::now(), result);
      }
    }
    #[cfg(debug_assertions)]
    if self.end.is_none()
      && let Err(violation) = self.core.check_invariants()
    {
      panic!("the core broke an invariant: {violation:?}");
    }
  }

  /// Does what the core asks, and gives the result of a call that has one at
  /// once.
  fn act(&mut self, action: Action) -> Option<Input> {
    match action {
      Action::Resolve { task, host, port } => self.resolve(task, host, port),
      Action::Connect {
        conn,
        addr,
        server_name,
        port,
        proxy,
        verify,
        keeps_way,
      } => {
        // Windows sends what has the address of an interface over that one.
        #[cfg(windows)]
        let _ = keeps_way;
        let target = conn::Target {
          conn,
          way: Way {
            addr,
            #[cfg(unix)]
            interface: keeps_way.then(|| uplink::to(addr.ip())).flatten(),
          },
          server_name,
          port,
          proxy,
          user_agent: Arc::clone(&self.user_agent),
          verify,
        };
        let results = self.results.clone();
        let connection = Connection::open(Arc::clone(&self.tls), target, results, Arc::clone(&self.room));
        self.connections.insert(conn, connection);
      }
      Action::SendTls { conn, data } => {
        if let Some(connection) = self.connections.get(&conn) {
          connection.send(data);
        }
      }
      Action::Close { conn } => drop(self.connections.remove(&conn)),
      Action::OpenUdp {
        socket,
        local,
        remote,
        send_buffer,
      } => {
        return Some(match Udp::open(socket, local, remote, send_buffer) {
          Ok(udp) => {
            self.udp = Some(udp);
            Input::UdpOpened { socket }
          }
          Err(error) => Input::UdpOpenFailed {
            socket,
            error: net_error(&error),
          },
        });
      }
      Action::SendUdp { socket, datagram } => {
        let sent = match &mut self.udp {
          Some(udp) if udp.id == socket => udp.send(datagram),
          _ => Err(io::ErrorKind::NotConnected.into()),
        };
        if let Err(error) = sent {
          let error = net_error(&error);
          return Some(Input::UdpSendFailed { socket, error });
        }
      }
      Action::CloseUdp { socket } => drop(self.udp.take_if(|udp| udp.id == socket)),
      Action::CreateTun => {
        return Some(match self.create_tun() {
          Ok(tun) => {
            let name = tun.name.clone();
            self.tun = Some(tun);
            Input::TunUp { name }
          }
          Err(error) => Input::TunFailed {
            error: error.to_string(),
          },
        });
      }
      Action::CloseTun(end) => {
        // On Windows the setup has given the network back. The adapter goes with
        // the driver: that can take long, and the logout is on its way.
        #[cfg(unix)]
        {
          self.tun = None;
        }
        self.shared.device_gone(end);
      }
      Action::WriteTun(packet) => {
        if let Some(Err(error)) = self.tun.as_mut().map(|tun| tun.write(packet)) {
          return Some(self.tun_gone(&error));
        }
      }
      Action::RunScript { task, reason, env } => return self.run_script(task, reason, env),
      Action::RunHip {
        task,
        args,
        app_version,
      } => self.run_hip(task, args, app_version),
      // A lookup cannot be stopped; the core drops what comes of it.
      Action::Abandon { task } => drop(self.wrappers.remove(&task)),
      Action::Log(line) => log(self.shared, &line),
      Action::Event(event) => self.event(event),
      Action::End(end) => self.end = Some(end),
    }
    None
  }

  fn event(&mut self, event: Event) {
    match event {
      Event::Transport(transport) => self.shared.transport_changed(transport),
      Event::Settings(configuration) => {
        let mtu = configuration.mtu.and_then(|mtu| usize::try_from(mtu).ok());
        if let (Some(mtu), Some(tun)) = (mtu, &mut self.tun) {
          tun.set_mtu(mtu);
        }
        self.shared.set_configuration(configuration);
      }
      Event::TunnelUp(info) => {
        if let Some(connected) = self.on_connected.take() {
          connected(info);
        }
      }
      Event::Reconnected => self.shared.reconnected(),
    }
  }

  fn resolve(&self, task: TaskId, host: String, port: u16) {
    let results = self.results.clone();
    let resolve = self.hooks.resolve.clone();
    tokio::spawn(async move {
      let found = spawn_blocking(move || look_up(resolve.as_ref(), &host, port)).await;
      let input = match found {
        Ok(Ok(addrs)) => Input::Resolved { task, addrs },
        Ok(Err(error)) => {
          debug!(target: "gpst", "The lookup failed: {error}");
          Input::ResolveFailed { task }
        }
        Err(_) => Input::ResolveFailed { task },
      };
      let _ = results.send(input).await;
    });
  }

  fn create_tun(&mut self) -> io::Result<Tun> {
    match self.target {
      Target::Device { interface, .. } => {
        // A test that forgot to inject a device must not change the network.
        assert!(!self.hooks.testing, "a test asked for a real tun device");
        Tun::device(interface.as_deref())
      }
      Target::Program(program) => {
        let (program, tun) = Program::start(program, std::mem::take(&mut self.env))?;
        self.program = Some(program);
        Ok(tun)
      }
      Target::Injected { fd, .. } => Tun::socket(fd.try_clone()?, INJECTED),
    }
  }

  fn run_script(&mut self, task: TaskId, reason: ScriptReason, env: Env) -> Option<Input> {
    let script = match self.target {
      Target::Device { script, .. }
      | Target::Injected {
        script: Some(script), ..
      } => script,
      Target::Injected { script: None, .. } | Target::Program(_) => {
        // No script runs beside a program, which starts with the environment
        // of the first one.
        if reason == ScriptReason::PreInit {
          self.env = env;
        }
        let status = ScriptStatus::Exited(0);
        return Some(Input::ScriptDone { task, status });
      }
    };
    let (script, results) = (script.clone(), self.results.clone());
    let slow = self.hooks.slow_script.unwrap_or(script::SLOW);
    tokio::spawn(async move {
      let status = script::run(&script, reason, env, slow).await;
      let _ = results.send(Input::ScriptDone { task, status }).await;
    });
    None
  }

  fn run_hip(&mut self, task: TaskId, args: Vec<String>, app_version: String) {
    // The core asks for one only when there is one.
    let Some(wrapper) = self.hip.clone() else { return };
    let (keep, stop) = oneshot::channel();
    self.wrappers.insert(task, keep);
    let (results, limit) = (self.results.clone(), self.hip_output);
    self.runs.spawn(async move {
      if let Some(result) = wrapper.run(&args, &app_version, limit, stop).await {
        let _ = results.send(Input::HipDone { task, result }).await;
      }
    });
  }

  /// Lets go of everything the attempt has.
  async fn finish(&mut self) {
    self.connections.clear();
    self.wrappers.clear();
    self.udp = None;
    // A run that waits to tell its result has no one left to tell.
    self.inbox.close();
    if let Some(program) = self.program.take() {
      program.stop().await;
    }
    self.tun = None;
    let ended = async { while self.runs.join_next().await.is_some() {} };
    if timeout(KILLED, ended).await.is_err() {
      debug!(target: "gpst", "The HIP wrapper was killed and has not ended yet");
    }
  }
}

/// Waits for `future` of what is there, or for ever.
async fn opt<'a, T, F: Future<Output = ()>>(value: Option<&'a T>, future: impl FnOnce(&'a T) -> F) {
  match value {
    Some(value) => future(value).await,
    None => pending().await,
  }
}

fn look_up(resolve: Option<&Resolve>, host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
  match resolve {
    Some(resolve) => resolve(host, port),
    None => Ok((host, port).to_socket_addrs()?.collect()),
  }
}

fn net_error(error: &io::Error) -> NetError {
  NetError(error.to_string())
}

/// Hands a line to the log, an error of the core as a warning.
pub fn log(shared: &Shared, line: &Line) {
  let level = match line.level {
    Level::Error => log::Level::Warn,
    Level::Info => log::Level::Info,
    Level::Debug => log::Level::Debug,
    Level::Trace => log::Level::Trace,
  };
  log::log!(target: "gpst", level, "{}", line.text);
  if line.cause {
    shared.set_last_error(&line.text);
  }
}
