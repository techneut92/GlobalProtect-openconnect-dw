#include <netdb.h>
#include <openconnect.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>

typedef struct vpn_session_info {
	long auth_expiration;
	int lifetime_secs;
	long user_expires;
	int lifetime_warning_prior;
	const char *lifetime_warning_message;
	/* Tunnel facts, captured once the tun device is up. */
	const char *tun_name;
	const char *ipaddr;
	const char *ipaddr6;
} vpn_session_info;

typedef void (*vpn_connected_callback)(int cmd_pipe_fd,
				       const vpn_session_info *session_info,
				       void *user_data);

typedef struct vpn_options {
	void *user_data;

	const char *server;
	const char *cookie;

	const char *user_agent;
	const char *os;
	const char *os_version;
	const char *client_version;
	const char *local_hostname;
	/* The host ID the sign-in sent, for getconfig. */
	const char *host_id;

	const char *script;
	const char *interface;
	const int script_tun;

	const char *certificate;
	const char *sslkey;
	const char *key_password;
	/* "pin-sha256:<base64>": a server certificate that fails verification
	 * is accepted when its public key has this hash. */
	const char *servercert;

	const uid_t csd_uid;
	const gid_t csd_gid;
	const char *csd_wrapper;

	const int reconnect_timeout;
	const int mtu;
	const int disable_ipv6;
	const int no_dtls;

	const int dpd_interval;
	const int no_xmlpost;

	/* Comma-separated DNS domains to scope the tunnel's resolver config to
	 * (exported to the vpnc-script as GP_DNS_DOMAINS); NULL/empty for the
	 * default behavior. */
	const char *dns_domains;

	/* Accept a server certificate that fails verification. */
	const int ignore_tls_errors;

	/* The address family tried first for the gateway: 4 or 6, or 0 for
	 * the system's order. */
	const int gateway_ip_family;
} vpn_options;

/* vpn_connect() result: the server certificate failed verification before
 * the tunnel came up. */
#define VPN_PEER_CERT_REJECTED 2

int vpn_connect(const vpn_options *options, vpn_connected_callback callback);
/* What validate_peer_cert answers under these options (for tests). */
int vpn_check_peer_cert(const vpn_options *options, const char *reason);
/* Run the main loop of an attempt whose tunnel is up on tun_fd but whose
 * connection to the gateway is gone, as after a network loss (for tests). */
int vpn_run_mainloop(const vpn_options *options, int tun_fd);
/* Log an error from a forked child, as openconnect's HIP child does, and
 * return the child's pid (for tests). */
pid_t vpn_progress_in_child(const vpn_options *options);
/* Write the split route as openconnect hands it to the vpnc-script into buf,
 * which is len bytes long. Returns 0, or -EINVAL for a route openconnect
 * discards, or one that does not fit. */
int vpn_split_route(const char *route, char *buf, size_t len);
/* Commands for a command pipe; each returns 0 or an errno value. */
int vpn_write_cancel(int fd);
int vpn_write_pause(int fd);
int vpn_write_statistics(int fd);

/* Implemented in Rust, each called with the vpn_options user_data. */
/* A non-zero return means the connection was cancelled already. */
extern int vpn_attach_command_pipe(void *user_data, int fd);
extern void vpn_detach_command_pipe(void *user_data);
extern void vpn_on_reconnected(void *user_data);
extern void vpn_tunnel_observed(void *user_data, const char *interface,
				const struct oc_ip_info *ip_info);
extern void vpn_tunnel_statistics(void *user_data,
				  const struct oc_stats *stats);
extern void vpn_transport_changed(void *user_data, int udp_state);
extern void vpn_peer_cert_rejected(void *user_data, const char *pin,
				   const char *reason);
/* keep: the message is an error that becomes the attempt's last error line. */
extern void vpn_attempt_log(void *user_data, int level, const char *msg,
			    int keep);
extern int vpn_resolve_gateway(const char *node, const char *service,
			       const struct addrinfo *hints,
			       struct addrinfo **result, int family);

extern void vpn_log(int level, const char *msg);

static char *format_message(const char *format, va_list args)
{
	va_list args_copy;
	va_copy(args_copy, args);
	int len = vsnprintf(NULL, 0, format, args_copy);
	va_end(args_copy);

	char *buffer = (char *)malloc(len + 1);
	if (buffer == NULL) {
		return NULL;
	}

	vsnprintf(buffer, len + 1, format, args);
	return buffer;
}

static void _log(int level, ...)
{
	va_list args;
	va_start(args, level);

	char *format = va_arg(args, char *);
	char *message = format_message(format, args);

	va_end(args);

	if (message == NULL) {
		vpn_log(PRG_ERR, "Failed to format log message");
	} else {
		vpn_log(level, message);
		free(message);
	}
}

#define LOG(level, ...) _log(level, __VA_ARGS__)
#define ERROR(...) LOG(PRG_ERR, __VA_ARGS__)
/* PRG_ERR is what vpn_log reports at warning level. */
#define WARN(...) LOG(PRG_ERR, __VA_ARGS__)
#define INFO(...) LOG(PRG_INFO, __VA_ARGS__)
#define DEBUG(...) LOG(PRG_DEBUG, __VA_ARGS__)
#define TRACE(...) LOG(PRG_TRACE, __VA_ARGS__)
