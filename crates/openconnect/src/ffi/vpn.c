#include <openconnect.h>
#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <gnutls/pkcs11.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <sys/utsname.h>
#include <unistd.h>

#include "vpn.h"

/* Create the GP_DNS_DOMAINS environ slot while the process is still
 * single-threaded. Later per-connect setenv() calls then only swap the value
 * of an existing entry instead of reallocating environ, which would race
 * lock-free getenv() readers on other threads (glibc getenv is not protected
 * against a concurrently growing environment). */
__attribute__((constructor)) static void gp_env_init(void)
{
	setenv("GP_DNS_DOMAINS", "", 0);
}

/* One connect attempt; openconnect hands it to every callback. */
struct vpn_context {
	struct openconnect_info *vpninfo;
	const vpn_options *options;
	vpn_connected_callback on_connected;
	int cmd_fd;
	int peer_cert_rejected;
	/* The process running the attempt; openconnect's children are others. */
	pid_t pid;
};

static struct vpn_context new_context(const vpn_options *options)
{
	return (struct vpn_context){
		.options = options,
		.cmd_fd = -1,
		.pid = getpid(),
	};
}

/* Log a message of this attempt. An error becomes the attempt's last error
 * line, unless openconnect is closing the session already: the errors of its
 * logout would hide what ended the session. */
static void attempt_log(struct vpn_context *context, int level,
			const char *message)
{
	int keep = level == PRG_ERR &&
		   !(context->vpninfo &&
		     openconnect_get_quit_reason(context->vpninfo));

	vpn_attempt_log(context->options->user_data, level, message, keep);
}

static void __attribute__((format(printf, 2, 3)))
attempt_error(struct vpn_context *context, const char *format, ...)
{
	va_list args;
	char *message;

	va_start(args, format);
	message = format_message(format, args);
	va_end(args);

	if (message == NULL) {
		ERROR("Failed to format log message");
	} else {
		attempt_log(context, PRG_ERR, message);
		free(message);
	}
}

/* openconnect calls this only for a server certificate that failed
 * verification; a non-zero return aborts the connection. */
static int validate_peer_cert(void *privdata, const char *reason)
{
	struct vpn_context *context = privdata;
	const vpn_options *options = context->options;
	const char *pin;

	if (options->ignore_tls_errors) {
		WARN("Accepting the server certificate though %s (TLS errors "
		     "are ignored for this connection)",
		     reason);
		return 0;
	}

	if (options->servercert &&
	    !openconnect_check_peer_cert_hash(context->vpninfo,
					      options->servercert)) {
		INFO("Accepting the server certificate though %s: it is the "
		     "one the gateway sign-in verified",
		     reason);
		return 0;
	}

	pin = openconnect_get_peer_cert_hash(context->vpninfo);
	attempt_error(context, "Rejecting the server certificate %s: %s",
		      pin ? pin : "(no hash)", reason);
	vpn_peer_cert_rejected(options->user_data, pin, reason);
	context->peer_cert_rejected = 1;
	return 1;
}

/* A child openconnect forked, such as the HIP wrapper's before its exec,
 * writes to its stderr, as openconnect's own children do: the logger and the
 * attempt's state take locks that another thread may have held at the fork. */
static void child_progress(const char *format, va_list args)
{
	char line[1024];

	if (vsnprintf(line, sizeof(line), format, args) > 0) {
		ssize_t written = write(STDERR_FILENO, line, strlen(line));
		(void)written;
	}
}

/* Print progress messages */
static void print_progress(void *privdata, int level, const char *format, ...)
{
	struct vpn_context *context = privdata;
	va_list args;
	char *message;

	va_start(args, format);
	if (getpid() != context->pid) {
		child_progress(format, args);
		va_end(args);
		return;
	}
	message = format_message(format, args);
	va_end(args);

	if (message == NULL) {
		ERROR("Failed to format log message");
	} else {
		/* Already formatted — hand it straight to the logger. LOG()
		 * would run it through vsnprintf a second time, misparsing any
		 * '%' in the message itself as a conversion (pkcs11: URIs carry
		 * e.g. id=%03, and server-supplied text lands in these
		 * messages, making stray conversions attacker-reachable).
		 * Upstream fix 6f860d3. */
		attempt_log(context, level, message);
		free(message);
	}
}

int vpn_check_peer_cert(const vpn_options *options, const char *reason)
{
	struct vpn_context context = new_context(options);
	int ret;

	context.vpninfo = openconnect_vpninfo_new("test", NULL, NULL, NULL,
						  print_progress, &context);
	if (!context.vpninfo)
		return -ENOMEM;
	ret = validate_peer_cert(&context, reason);
	openconnect_vpninfo_free(context.vpninfo);
	return ret;
}

/* Hand the tunnel's settings to Rust, once the vpnc-script has applied them.
 * Runs on the connection thread, where they are stable. */
static const struct oc_ip_info *observe_tunnel(struct vpn_context *context)
{
	const struct oc_ip_info *ip_info = NULL;

	if (openconnect_get_ip_info(context->vpninfo, &ip_info, NULL, NULL))
		ip_info = NULL;
	vpn_tunnel_observed(context->options->user_data,
			    openconnect_get_ifname(context->vpninfo), ip_info);
	return ip_info;
}

static uint32_t ipv4_netmask(int length)
{
	return length ? htonl(0xffffffffu << (32 - length)) : 0;
}

static int leading_ones(uint32_t word)
{
	int count = 0;

	while (count < 32 && (word & (0x80000000u >> count)))
		count++;
	return count;
}

/* The prefix length of an IPv6 netmask, or -1. script.c takes whole-byte
 * netmasks only. */
static int ipv6_netmask_length(const struct in6_addr *netmask)
{
	int bytes = 0, i;

	while (bytes < 16 && netmask->s6_addr[bytes] == 0xff)
		bytes++;
	for (i = bytes; i < 16; i++)
		if (netmask->s6_addr[i])
			return -1;
	return bytes * 8;
}

/* The rules of process_split_xxclude() in openconnect's script.c, which hands
 * the routes to the vpnc-script: an IPv4 network with its host bits cleared,
 * an IPv6 address as given, each with its prefix length. A negative length,
 * which script.c passes on but no route takes, is discarded too. */
int vpn_split_route(const char *route, char *buf, size_t len)
{
	const char *slash = strchr(route, '/');
	struct in_addr network, netmask;
	char address[20], *end;
	int length, written;

	if (strchr(route, ':')) {
		int address_length = slash ? (int)(slash - route) : (int)strlen(route);
		struct in6_addr netmask6;

		if (!slash) {
			length = 128;
		} else if ((length = strtol(slash + 1, &end, 10)) <= 128 &&
			   (*end == '\0' || isspace((unsigned char)*end))) {
			/* /N */
		} else if (inet_pton(AF_INET6, slash + 1, &netmask6) > 0) {
			length = ipv6_netmask_length(&netmask6);
		} else {
			return -EINVAL;
		}
		if (length < 0)
			return -EINVAL;
		written = snprintf(buf, len, "%.*s/%d", address_length, route,
				   length);
	} else {
		snprintf(address, sizeof(address), "%.*s",
			 slash ? (int)(slash - route) : (int)sizeof(address), route);
		if (!inet_aton(address, &network))
			return -EINVAL;
		if (!slash) {
			length = 32;
		} else if ((length = strtol(slash + 1, &end, 10)) <= 32 &&
			   *end != '.') {
			/* /N */
		} else if (inet_aton(slash + 1, &netmask)) {
			length = leading_ones(ntohl(netmask.s_addr));
			if (ipv4_netmask(length) != netmask.s_addr)
				return -EINVAL;
		} else {
			return -EINVAL;
		}
		if (length < 0)
			return -EINVAL;
		network.s_addr &= ipv4_netmask(length);
		if (!inet_ntop(AF_INET, &network, address, sizeof(address)))
			return -EINVAL;
		written = snprintf(buf, len, "%s/%d", address, length);
	}
	return written < 0 || (size_t)written >= len ? -EINVAL : 0;
}

static void statistics_handler(void *privdata, const struct oc_stats *stats)
{
	struct vpn_context *context = privdata;

	vpn_tunnel_statistics(context->options->user_data, stats);
}

static void udp_state_handler(void *privdata, int udp_state)
{
	struct vpn_context *context = privdata;

	vpn_transport_changed(context->options->user_data, udp_state);
}

static int resolve_gateway(void *privdata, const char *node,
			   const char *service, const struct addrinfo *hints,
			   struct addrinfo **result)
{
	struct vpn_context *context = privdata;

	return vpn_resolve_gateway(node, service, hints, result,
				   context->options->gateway_ip_family);
}

/* Fired by openconnect each time its TLS reconnect succeeded: after a DPD
 * failure, a rekey, or a pause of a tunnel without ESP. The settings the
 * gateway sends again are not observed: the vpnc-script applies addresses,
 * routes and DNS only at the setup (its reconnect step runs hooks only), so
 * the tunnel keeps using those of the setup. */
static void reconnected_handler(void *privdata)
{
	struct vpn_context *context = privdata;

	INFO("Tunnel re-established");
	vpn_on_reconnected(context->options->user_data);
}

static void setup_tun_handler(void *privdata)
{
	struct vpn_context *context = privdata;
	struct openconnect_info *vpninfo = context->vpninfo;
	const vpn_options *options = context->options;
	int ret;

	if (options->script_tun) {
		ret = openconnect_setup_tun_script(vpninfo, options->script);
	} else {
		ret = openconnect_setup_tun_device(vpninfo, options->script,
						   options->interface);
	}

	if (!ret) {
		/* The tun device is up now, so the assigned addresses and the
		 * interface name are available. These pointers are owned by
		 * vpninfo and stay valid for this synchronous callback. */
		const struct oc_ip_info *ip_info = observe_tunnel(context);

		vpn_session_info session_info = {
			.auth_expiration = (long)openconnect_get_auth_expiration(vpninfo),
			.lifetime_secs = openconnect_get_gp_session_lifetime(vpninfo),
			.user_expires = (long)openconnect_get_gp_user_expires(vpninfo),
			.lifetime_warning_prior =
			    openconnect_get_gp_lifetime_notify_prior(vpninfo),
			.lifetime_warning_message =
			    openconnect_get_gp_lifetime_notify_message(vpninfo),
			.tun_name = openconnect_get_ifname(vpninfo),
			.ipaddr = ip_info ? ip_info->addr : NULL,
			.ipaddr6 = ip_info ? ip_info->addr6 : NULL,
		};
		context->on_connected(context->cmd_fd, &session_info,
				      options->user_data);
	}
}

/* Set up the attempt's vpninfo and command pipe. Returns 0, 1 for a failure
 * in the local setup, or -EINTR when the attempt was cancelled before it
 * started. */
static int start_attempt(struct vpn_context *context)
{
	const vpn_options *options = context->options;
	struct openconnect_info *vpninfo;
	struct utsname utsbuf;
	const char *effective_local_hostname = NULL;

	INFO("USER_AGENT: %s", options->user_agent);
	INFO("OS: %s", options->os);
	INFO("CLIENT_VERSION: %s", options->client_version);
	INFO("HOST_ID: %s", options->host_id ? options->host_id : "(not set)");
	INFO("VPNC_SCRIPT: %s", options->script);
	INFO("SCRIPT_TUN: %d", options->script_tun);
	INFO("CSD_USER: %d", options->csd_uid);
	INFO("CSD_GROUP: %d", options->csd_gid);
	INFO("CSD_WRAPPER: %s", options->csd_wrapper);
	INFO("RECONNECT_TIMEOUT: %d", options->reconnect_timeout);
	INFO("MTU: %d", options->mtu);
	INFO("DISABLE_IPV6: %d", options->disable_ipv6);
	INFO("GATEWAY_IP_FAMILY: %d", options->gateway_ip_family);
	INFO("NO_DTLS: %d", options->no_dtls);
	INFO("DPD_INTERVAL: %d", options->dpd_interval);
	INFO("NO_XMLPOST: %d", options->no_xmlpost);
	INFO("IGNORE_TLS_ERRORS: %d", options->ignore_tls_errors);
	INFO("SERVER_CERT_PIN: %s",
	     options->servercert ? options->servercert : "(not set)");

	vpninfo = openconnect_vpninfo_new(options->user_agent,
					  validate_peer_cert, NULL, NULL,
					  print_progress, context);

	if (!vpninfo) {
		attempt_error(context, "openconnect_vpninfo_new failed");
		return 1;
	}
	context->vpninfo = vpninfo;

	openconnect_set_loglevel(vpninfo, PRG_TRACE);
	openconnect_set_stats_handler(vpninfo, statistics_handler);
	openconnect_set_udp_state_handler(vpninfo, udp_state_handler);
	openconnect_set_setup_tun_handler(vpninfo, setup_tun_handler);
	openconnect_set_reconnected_handler(vpninfo, reconnected_handler);
	openconnect_init_ssl();
	openconnect_set_protocol(vpninfo, "gp");
	openconnect_parse_url(vpninfo, options->server);
	if (options->gateway_ip_family) {
		openconnect_override_getaddrinfo(vpninfo, resolve_gateway);
	}
	openconnect_set_cookie(vpninfo, options->cookie);
	openconnect_set_useragent(vpninfo, options->user_agent);

	if (options->os) {
		openconnect_set_reported_os(vpninfo, options->os);
	}

	if (options->os_version) {
		openconnect_set_gp_os_version(vpninfo, options->os_version);
	}

	if (options->client_version) {
		openconnect_set_gp_app_version(vpninfo,
					       options->client_version);
	}

	if (options->host_id) {
		openconnect_set_gp_host_id(vpninfo, options->host_id);
	}

	effective_local_hostname = options->local_hostname;
	if (!effective_local_hostname && !uname(&utsbuf)) {
		effective_local_hostname = utsbuf.nodename;
	}
	if (effective_local_hostname) {
		openconnect_set_localname(vpninfo, effective_local_hostname);
	}

	INFO("LOCAL_HOSTNAME: %s",
	     effective_local_hostname ? effective_local_hostname : "(not set)");

	/* The vpnc-script child inherits this process's environment (openconnect
	 * forks and execs it), so the scoped-DNS opt-in travels as an env var.
	 * Always (re)set it: a value left over from a previous connection must
	 * not leak into this one. An empty value means "not scoped" (the script
	 * only acts on a non-empty list) — never unsetenv(): the constructor
	 * below created the slot before any thread existed, and value-only
	 * updates don't reallocate environ, which keeps concurrent getenv()
	 * readers elsewhere in the process out of harm's way. */
	if (options->dns_domains && options->dns_domains[0]) {
		INFO("DNS_DOMAINS: %s", options->dns_domains);
		setenv("GP_DNS_DOMAINS", options->dns_domains, 1);
	} else {
		setenv("GP_DNS_DOMAINS", "", 1);
	}

	if (options->certificate) {
		/*
		 * gpservice is long-lived and the tunnel runs in-process (no
		 * fork per connect), but GnuTLS's PKCS#11 token cache is
		 * process-global. After a YubiKey re-seat, a pcscd cycle, or a
		 * suspend/resume, that cache goes stale and
		 * gnutls_pkcs11_obj_import_url() returns "data not available"
		 * even though the cert is physically present. A fresh vpninfo
		 * does not reset it, so re-init the PKCS#11 subsystem here (the
		 * GnuTLS API made for "tokens changed") before loading a
		 * pkcs11: cert. Non-pkcs11 (file) certs are unaffected.
		 */
		if (strncmp(options->certificate, "pkcs11:", 7) == 0) {
			gnutls_pkcs11_reinit();
		}
		INFO("Setting client certificate: %s", options->certificate);
		openconnect_set_client_cert(vpninfo, options->certificate,
					    options->sslkey);
	}

	if (options->key_password) {
		openconnect_set_key_password(vpninfo, options->key_password);
	}

	if (options->no_xmlpost) {
		openconnect_set_xmlpost(vpninfo, 0);
	}

	if (options->csd_wrapper &&
	    (openconnect_setup_csd(vpninfo, options->csd_uid, 1,
				   options->csd_wrapper) ||
	     openconnect_set_csd_gid(vpninfo, options->csd_gid))) {
		attempt_error(context, "Failed to set up the HIP/CSD wrapper");
		return 1;
	}

	if (options->mtu > 0) {
		int mtu = options->mtu < 576 ? 576 : options->mtu;
		openconnect_set_reqmtu(vpninfo, mtu);
	}

	if (options->disable_ipv6) {
		openconnect_disable_ipv6(vpninfo);
	}

	if (options->dpd_interval > 0) {
		openconnect_set_dpd(vpninfo, options->dpd_interval);
	}

	context->cmd_fd = openconnect_setup_cmd_pipe(vpninfo);
	if (context->cmd_fd < 0) {
		attempt_error(context, "openconnect_setup_cmd_pipe failed");
		return 1;
	}
	if (vpn_attach_command_pipe(options->user_data, context->cmd_fd)) {
		INFO("The connection was cancelled before it started");
		return -EINTR;
	}
	return 0;
}

/* Open the tunnel's connection to the gateway. Returns 0,
 * VPN_PEER_CERT_REJECTED, 1, or openconnect's negative errno. */
static int connect_gateway(struct vpn_context *context)
{
	struct openconnect_info *vpninfo = context->vpninfo;
	int ret = openconnect_make_cstp_connection(vpninfo);

	if (ret) {
		/* openconnect logged the reason, which stays the attempt's
		 * last error line. */
		ERROR("openconnect_make_cstp_connection failed: %d", ret);
		if (context->peer_cert_rejected)
			return VPN_PEER_CERT_REJECTED;
		return ret > 0 ? 1 : ret;
	}

	if (context->options->no_dtls || openconnect_setup_dtls(vpninfo, 60) != 0) {
		openconnect_disable_dtls(vpninfo);
	}
	return 0;
}

/* Run the tunnel until the attempt ends; returns openconnect's negative
 * errno. */
static int run_mainloop(struct vpn_context *context)
{
	int ret;

	while (!(ret = openconnect_mainloop(context->vpninfo,
					    context->options->reconnect_timeout,
					    10))) {
		/* ret == 0: the caller paused us (resume from sleep). The next
		 * entry brings the tunnel back with the tun kept up. Without ESP
		 * that is ssl_reconnect(), which fires reconnected_handler once it
		 * succeeds; ESP comes back through its probes or the TLS fallback,
		 * which fire nothing and report only the transport. So report the
		 * resume now, before the gateway answers; if the re-entry fails,
		 * the main loop returns non-zero. The tunnel keeps the settings of
		 * its setup. */
		INFO("openconnect_mainloop returned 0, reconnecting");
		vpn_on_reconnected(context->options->user_data);
	}
	INFO("openconnect_mainloop returned %d, exiting", ret);
	return ret;
}

/* Freeing vpninfo closes the command pipe and the PKCS#11 session its client
 * key holds, so a token login never outlives the attempt. The pipe is
 * detached first, so a late command writes nowhere. */
static void end_attempt(struct vpn_context *context)
{
	vpn_detach_command_pipe(context->options->user_data);
	if (context->vpninfo)
		openconnect_vpninfo_free(context->vpninfo);
}

/* Run one connect attempt until it ends. Returns VPN_PEER_CERT_REJECTED,
 * 1 for a failure in the local setup, -EINTR when the attempt was cancelled
 * before it started, else openconnect's negative errno from the CSTP
 * connection or its main loop. */
int vpn_connect(const vpn_options *options, vpn_connected_callback callback)
{
	struct vpn_context context = new_context(options);
	int ret;

	context.on_connected = callback;
	ret = start_attempt(&context);

	if (!ret)
		ret = connect_gateway(&context);
	if (!ret)
		ret = run_mainloop(&context);
	end_attempt(&context);
	return ret;
}

int vpn_run_mainloop(const vpn_options *options, int tun_fd)
{
	struct vpn_context context = new_context(options);
	int ret = start_attempt(&context);

	if (!ret && openconnect_setup_tun_fd(context.vpninfo, tun_fd))
		ret = 1;
	if (!ret)
		ret = run_mainloop(&context);
	end_attempt(&context);
	return ret;
}

pid_t vpn_progress_in_child(const vpn_options *options)
{
	struct vpn_context context = new_context(options);
	pid_t child = fork();

	if (!child) {
		print_progress(&context, PRG_ERR, "Logged by a %s child\n",
			       "forked");
		_exit(0);
	}
	return child;
}

static int write_command(int fd, char command)
{
	ssize_t written;

	do {
		written = write(fd, &command, 1);
	} while (written < 0 && errno == EINTR);
	return written == 1 ? 0 : (written < 0 ? errno : EIO);
}

int vpn_write_cancel(int fd)
{
	return write_command(fd, OC_CMD_CANCEL);
}

int vpn_write_pause(int fd)
{
	return write_command(fd, OC_CMD_PAUSE);
}

int vpn_write_statistics(int fd)
{
	return write_command(fd, OC_CMD_STATS);
}
