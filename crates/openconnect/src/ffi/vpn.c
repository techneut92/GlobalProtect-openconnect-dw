#include <openconnect.h>
#include <gnutls/pkcs11.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <sys/utsname.h>
#include <unistd.h>

#include "vpn.h"

void *g_user_data;

/* Create the GP_DNS_DOMAINS environ slot while the process is still
 * single-threaded. Later per-connect setenv() calls then only swap the value
 * of an existing entry instead of reallocating environ, which would race
 * lock-free getenv() readers on other threads (glibc getenv is not protected
 * against a concurrently growing environment). */
__attribute__((constructor)) static void gp_env_init(void)
{
	setenv("GP_DNS_DOMAINS", "", 0);
}

static int g_cmd_pipe_fd = -1;
static const char *g_vpnc_script;
static const char *g_vpnc_interface;
static int g_script_tun;
static int g_ignore_tls_errors;
static int g_peer_cert_rejected;
static vpn_connected_callback on_vpn_connected;

static void use_options(const vpn_options *options)
{
	g_user_data = options->user_data;
	g_vpnc_script = options->script;
	g_vpnc_interface = options->interface;
	g_script_tun = options->script_tun;
	g_ignore_tls_errors = options->ignore_tls_errors;
	g_peer_cert_rejected = 0;
}

/* openconnect calls this only for a server certificate that failed
 * verification; a non-zero return aborts the connection. */
static int validate_peer_cert(__attribute__((unused)) void *_vpninfo,
			      const char *reason)
{
	if (g_ignore_tls_errors) {
		WARN("Accepting the server certificate though %s (TLS errors "
		     "are ignored for this connection)",
		     reason);
		return 0;
	}

	ERROR("Rejecting the server certificate: %s", reason);
	g_peer_cert_rejected = 1;
	return 1;
}

int vpn_check_peer_cert(const vpn_options *options, const char *reason)
{
	use_options(options);
	return validate_peer_cert(NULL, reason);
}

/* End a connect attempt. Freeing vpninfo closes the PKCS#11 session its
 * client key holds, so a token login never outlives the attempt; the
 * command pipe is forgotten first, so a late disconnect writes nowhere. */
static int end_connect(struct openconnect_info *vpninfo, int ret)
{
	g_cmd_pipe_fd = -1;
	openconnect_vpninfo_free(vpninfo);
	return ret;
}

/* Print progress messages */
static void print_progress(__attribute__((unused)) void *_vpninfo, int level,
			   const char *format, ...)
{
	va_list args;
	va_start(args, format);
	char *message = format_message(format, args);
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
		vpn_log(level, message);
		free(message);
	}
}

/* Fired by openconnect each time the tunnel is re-established after an
 * internal reconnect (DPD failure, or a pause we injected on resume from
 * sleep). privdata is vpninfo (we don't use new_with_cbdata); route to Rust
 * with the caller's user_data like the other callbacks. */
static void reconnected_handler(__attribute__((unused)) void *privdata)
{
	INFO("Tunnel re-established");
	vpn_on_reconnected(g_user_data);
}

static void setup_tun_handler(void *_vpninfo)
{
	int ret;
	if (g_script_tun) {
		ret = openconnect_setup_tun_script(_vpninfo, g_vpnc_script);
	} else {
		ret = openconnect_setup_tun_device(_vpninfo, g_vpnc_script,
						   g_vpnc_interface);
	}

	if (!ret) {
		/* The tun device is up now, so the assigned addresses and the
		 * interface name are available. These pointers are owned by
		 * vpninfo and stay valid for this synchronous callback. */
		const struct oc_ip_info *ip_info = NULL;
		openconnect_get_ip_info(_vpninfo, &ip_info, NULL, NULL);

		vpn_session_info session_info = {
			.auth_expiration = (long)openconnect_get_auth_expiration(_vpninfo),
			.lifetime_secs = openconnect_get_gp_session_lifetime(_vpninfo),
			.user_expires = (long)openconnect_get_gp_user_expires(_vpninfo),
			.lifetime_warning_prior =
			    openconnect_get_gp_lifetime_notify_prior(_vpninfo),
			.lifetime_warning_message =
			    openconnect_get_gp_lifetime_notify_message(_vpninfo),
			.tun_name = openconnect_get_ifname(_vpninfo),
			.ipaddr = ip_info ? ip_info->addr : NULL,
			.ipaddr6 = ip_info ? ip_info->addr6 : NULL,
		};
		on_vpn_connected(g_cmd_pipe_fd, &session_info, g_user_data);
	}
}

/* Initialize VPN connection */
int vpn_connect(const vpn_options *options, vpn_connected_callback callback)
{
	struct openconnect_info *vpninfo;
	struct utsname utsbuf;
	const char *effective_local_hostname = NULL;

	use_options(options);
	on_vpn_connected = callback;

	INFO("USER_AGENT: %s", options->user_agent);
	INFO("OS: %s", options->os);
	INFO("CLIENT_VERSION: %s", options->client_version);
	INFO("VPNC_SCRIPT: %s", options->script);
	INFO("SCRIPT_TUN: %d", g_script_tun);
	INFO("CSD_USER: %d", options->csd_uid);
	INFO("CSD_GROUP: %d", options->csd_gid);
	INFO("CSD_WRAPPER: %s", options->csd_wrapper);
	INFO("RECONNECT_TIMEOUT: %d", options->reconnect_timeout);
	INFO("MTU: %d", options->mtu);
	INFO("DISABLE_IPV6: %d", options->disable_ipv6);
	INFO("NO_DTLS: %d", options->no_dtls);
	INFO("DPD_INTERVAL: %d", options->dpd_interval);
	INFO("NO_XMLPOST: %d", options->no_xmlpost);
	INFO("IGNORE_TLS_ERRORS: %d", options->ignore_tls_errors);

	vpninfo =
	    openconnect_vpninfo_new(options->user_agent, validate_peer_cert,
				    NULL, NULL, print_progress, NULL);

	if (!vpninfo) {
		ERROR("openconnect_vpninfo_new failed");
		return 1;
	}

	openconnect_set_loglevel(vpninfo, PRG_TRACE);
	openconnect_init_ssl();
	openconnect_set_protocol(vpninfo, "gp");
	openconnect_parse_url(vpninfo, options->server);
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
		ERROR("Failed to set up the HIP/CSD wrapper");
		return end_connect(vpninfo, 1);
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

	g_cmd_pipe_fd = openconnect_setup_cmd_pipe(vpninfo);
	if (g_cmd_pipe_fd < 0) {
		ERROR("openconnect_setup_cmd_pipe failed");
		return end_connect(vpninfo, 1);
	}

	// Essential step
	if (openconnect_make_cstp_connection(vpninfo) != 0) {
		ERROR("openconnect_make_cstp_connection failed");
		return end_connect(vpninfo,
				   g_peer_cert_rejected ? VPN_PEER_CERT_REJECTED : 1);
	}

	if (options->no_dtls || openconnect_setup_dtls(vpninfo, 60) != 0) {
		openconnect_disable_dtls(vpninfo);
	}

	// Essential step
	openconnect_set_setup_tun_handler(vpninfo, setup_tun_handler);
	openconnect_set_reconnected_handler(vpninfo, reconnected_handler);

	while (1) {
		int ret = openconnect_mainloop(vpninfo,
					       options->reconnect_timeout, 10);

		if (ret) {
			INFO("openconnect_mainloop returned %d, exiting", ret);
			return end_connect(vpninfo, ret);
		}

		/* ret == 0 means the caller paused us (the resume-from-sleep
		 * reconnect). openconnect re-establishes the tunnel on the next
		 * mainloop entry, but via the fresh-connect path -- which, unlike its
		 * internal ssl_reconnect(), does NOT fire the reconnected handler, and
		 * skips setup_tun because the tun stays up. So neither callback runs and
		 * the VPN state would be stuck on "Reconnecting". Notify Rust ourselves
		 * so it can flip back to Connected. If the re-entry ultimately fails,
		 * the mainloop returns non-zero above and the Rust side re-establishes
		 * from scratch. */
		INFO("openconnect_mainloop returned 0, reconnecting");
		vpn_on_reconnected(g_user_data);
	}
}

/* Force an immediate teardown-and-reconnect of the tunnel, reusing the
 * existing cookie (no re-auth). OC_CMD_PAUSE makes openconnect_mainloop
 * return 0, and the vpn_connect loop re-enters it, which reconnects — the
 * same mechanism as the CLI's SIGUSR2 "user requested reconnect". Used on
 * resume from sleep, where waiting for DPD to notice the dead peer takes
 * minutes. */
void vpn_pause(void)
{
	char cmd = OC_CMD_PAUSE;

	INFO("Pausing VPN connection for reconnect: %d", g_cmd_pipe_fd);

	if (write(g_cmd_pipe_fd, &cmd, 1) < 0) {
		ERROR("Failed to write to command pipe, VPN connection may not "
		      "be paused");
	}
}

/* Stop the VPN connection */
void vpn_disconnect()
{
	char cmd = OC_CMD_CANCEL;

	INFO("Stopping VPN connection: %d", g_cmd_pipe_fd);

	if (write(g_cmd_pipe_fd, &cmd, 1) < 0) {
		ERROR("Failed to write to command pipe, VPN connection may not "
		      "be stopped");
	}
}
