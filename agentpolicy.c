/* $OpenSSH$ */
/*
 * Agent forwarding policy boundary (sshd_config side).
 *
 * The agent socket created by sshd for a forwarded agent is the single
 * chokepoint through which every key use by a process on the jump host
 * passes.  This module attaches a stateful filter to each accepted agent
 * connection, evaluates a per-session policy built from the
 * Match-resolved sshd_config, records usage as JSON Lines and invokes an
 * alert command on policy violations.
 *
 * Context (target host and remote command) is obtained, in order of
 * reliability:
 *   1. an explicit agent extension sent by a patched ssh(1) before any
 *      key operation;
 *   2. the peer process credentials and argv (SO_PEERCRED plus
 *      /proc/<pid>/cmdline), which also works with unmodified ssh clients.
 */

#include "includes.h"

#include <sys/types.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/file.h>
#include <sys/queue.h>
#include <sys/wait.h>
#include <sys/un.h>

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <pwd.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "agentpolicy.h"
#include "authfd.h"
#include "channels.h"
#include "digest.h"
#include "log.h"
#include "match.h"
#include "misc.h"
#include "pathnames.h"
#include "servconf.h"
#include "sshbuf.h"
#include "sshkey.h"
#include "xmalloc.h"

/* Must stay in sync with AGENT_MAX_LEN in ssh-agent.c. */
#define AFP_MAX_MSG_LEN		(256 * 1024)
#define AFP_JSON_MAX		(64 * 1024)
#define AFP_PROC_READ_MAX	(64 * 1024)

enum afp_ctx_source {
	AFP_CTX_NONE = 0,
	AFP_CTX_CLIENT = 1,
	AFP_CTX_PEER = 2
};

/* Process-wide policy snapshot, one per sshd-session connection. */
struct afp_session {
	int		mode;		/* AGENT_FWD_POLICY_* */
	char		*user;
	char		*home;
	char		*src_ip;
	char		*audit_log;	/* JSONL path or NULL */
	char		*alert_command;	/* shell command or NULL */
	char		*host_patterns;	/* comma-joined glob list or NULL */
	char		*command_patterns;
	u_int		num_host_rules;
	u_int		num_command_rules;
};

/* Per accepted agent connection (filter context). */
struct afp_conn {
	struct afp_session	*pol;
	struct sshbuf		*in;	/* agent request reassembly */

	/* Context from the client extension. */
	char			*host;
	char			*command;
	char			*resolved;
	enum afp_ctx_source	ctx_source;

	/* Context derived from the peer process. */
	uid_t			peer_uid;
	pid_t			peer_pid;
	char			peer_comm[64];
	char			**peer_argv;
	int			peer_argc;
	int			peer_is_ssh;
	char			*peer_host;
	char			*peer_command;

	int			alert_sent;
	u_int			num_sign;
	u_int			num_deny;
};

static struct afp_session *afp_sess;

static const char *
afp_mode_name(int mode)
{
	switch (mode) {
	case AGENT_FWD_POLICY_AUDIT:
		return "audit";
	case AGENT_FWD_POLICY_ENFORCE:
		return "enforce";
	default:
		return "off";
	}
}

static const char *
afp_source_name(enum afp_ctx_source src)
{
	switch (src) {
	case AFP_CTX_CLIENT:
		return "client-extension";
	case AFP_CTX_PEER:
		return "peer-process";
	default:
		return "none";
	}
}

/* ------------------------------------------------------------------ */
/* JSONL audit logging                                                 */
/* ------------------------------------------------------------------ */

static void
afp_json_string(struct sshbuf *b, const char *s)
{
	const u_char *p;

	if (s == NULL)
		s = "";
	sshbuf_put(b, "\"", 1);
	for (p = (const u_char *)s; *p != '\0'; p++) {
		if (*p == '"' || *p == '\\')
			sshbuf_putf(b, "\\%c", *p);
		else if (*p < 0x20)
			sshbuf_putf(b, "\\u%04x", *p);
		else
			sshbuf_put(b, p, 1);
	}
	sshbuf_put(b, "\"", 1);
}

static void
afp_timestamp(char *buf, size_t len)
{
	struct timespec ts;
	struct tm tm;
	int off;

	if (clock_gettime(CLOCK_REALTIME, &ts) != 0) {
		ts.tv_sec = time(NULL);
		ts.tv_nsec = 0;
	}
	localtime_r(&ts.tv_sec, &tm);
	off = (int)(tm.tm_gmtoff / 3600);
	snprintf(buf, len, "%04d-%02d-%02dT%02d:%02d:%02d.%03ld%+03d:%02d",
	    tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday,
	    tm.tm_hour, tm.tm_min, tm.tm_sec,
	    (long)(ts.tv_nsec / 1000000),
	    off, (int)((tm.tm_gmtoff % 3600) / 60));
}

static const char *
afp_conn_host(struct afp_conn *ac)
{
	if (ac->host != NULL && *ac->host != '\0')
		return ac->host;
	if (ac->peer_host != NULL)
		return ac->peer_host;
	return "";
}

static const char *
afp_conn_command(struct afp_conn *ac)
{
	if (ac->command != NULL)
		return ac->command;
	if (ac->peer_command != NULL)
		return ac->peer_command;
	return "";
}

/*
 * Append one JSON Lines record.  A concise mirror line is also sent to the
 * normal sshd log so records are available via syslog/journald even when
 * no AuditLog file is configured.
 */
static void
afp_audit(struct afp_conn *ac, const char *event, const char *decision,
    const char *reason, const char *key_type, const char *key_fp)
{
	struct sshbuf *b;
	char ts[64];
	const char *host, *command;
	int fd;
	ssize_t w;
	size_t off;

	if (ac == NULL || ac->pol == NULL)
		return;
	afp_timestamp(ts, sizeof(ts));
	host = afp_conn_host(ac);
	command = afp_conn_command(ac);

	if ((b = sshbuf_new()) == NULL)
		return;
	sshbuf_putf(b, "{\"time\":");
	afp_json_string(b, ts);
	sshbuf_putf(b, ",\"event\":");
	afp_json_string(b, event);
	sshbuf_putf(b, ",\"policy_mode\":");
	afp_json_string(b, afp_mode_name(ac->pol->mode));
	sshbuf_putf(b, ",\"decision\":");
	afp_json_string(b, decision ? decision : "info");
	sshbuf_putf(b, ",\"reason\":");
	afp_json_string(b, reason ? reason : AFP_REASON_OK);
	sshbuf_putf(b, ",\"user\":");
	afp_json_string(b, ac->pol->user);
	sshbuf_putf(b, ",\"source_ip\":");
	afp_json_string(b, ac->pol->src_ip);
	sshbuf_putf(b, ",\"context_source\":");
	afp_json_string(b, afp_source_name(ac->ctx_source));
	sshbuf_putf(b, ",\"target_host\":");
	afp_json_string(b, host);
	sshbuf_putf(b, ",\"resolved_host\":");
	afp_json_string(b, ac->resolved);
	sshbuf_putf(b, ",\"command\":");
	afp_json_string(b, command);
	sshbuf_putf(b, ",\"peer_uid\":%llu",
	    (unsigned long long)ac->peer_uid);
	sshbuf_putf(b, ",\"peer_pid\":%ld", (long)ac->peer_pid);
	sshbuf_putf(b, ",\"peer_comm\":");
	afp_json_string(b, ac->peer_comm[0] ? ac->peer_comm : "");
	sshbuf_putf(b, ",\"peer_ssh\":%s",
	    ac->peer_is_ssh ? "true" : "false");
	if (key_type != NULL) {
		sshbuf_putf(b, ",\"key_type\":");
		afp_json_string(b, key_type);
	}
	if (key_fp != NULL) {
		sshbuf_putf(b, ",\"key_fingerprint\":");
		afp_json_string(b, key_fp);
	}
	sshbuf_putf(b, "}\n");

	if (sshbuf_len(b) > AFP_JSON_MAX)
		sshbuf_consume(b, sshbuf_len(b) - AFP_JSON_MAX);

	if (ac->pol->audit_log != NULL) {
		fd = open(ac->pol->audit_log,
		    O_WRONLY|O_CREAT|O_APPEND|O_CLOEXEC, 0600);
		if (fd == -1) {
			error_f("AgentForwardPolicy: cannot open audit log "
			    "\"%s\": %s", ac->pol->audit_log,
			    strerror(errno));
		} else {
			/*
			 * O_APPEND makes each write land at EOF; a single
			 * write of a JSON line is atomic enough for the
			 * multi-process sshd-session writers.
			 */
			for (off = 0; off < sshbuf_len(b); off += (size_t)w) {
				w = write(fd, sshbuf_ptr(b) + off,
				    sshbuf_len(b) - off);
				if (w <= 0) {
					if (w == -1 && errno == EINTR)
						continue;
					error_f("AgentForwardPolicy: "
					    "write audit log: %s",
					    strerror(errno));
					break;
				}
			}
			close(fd);
		}
	}

	if (strcmp(decision ? decision : "", "deny") == 0) {
		error("AgentForwardPolicy DENY event=%s reason=%s user=%s "
		    "src=%s host=%s command=%.200s peer=%s pid=%ld key=%s",
		    event, reason ? reason : "", ac->pol->user,
		    ac->pol->src_ip, host, command,
		    ac->peer_comm[0] ? ac->peer_comm : "?",
		    (long)ac->peer_pid, key_fp ? key_fp : "-");
	} else {
		logit("AgentForwardPolicy %s event=%s reason=%s user=%s "
		    "src=%s host=%s command=%.200s key=%s",
		    decision ? decision : "info", event,
		    reason ? reason : AFP_REASON_OK, ac->pol->user,
		    ac->pol->src_ip, host, command, key_fp ? key_fp : "-");
	}
	sshbuf_free(b);
}

/* ------------------------------------------------------------------ */
/* Alert command                                                      */
/* ------------------------------------------------------------------ */

static void
afp_run_alert(struct afp_conn *ac, const char *reason, const char *key_fp)
{
	struct afp_session *s = ac->pol;
	char uidbuf[32], pidbuf[32];
	pid_t pid;
	int devfd;

	if (s->alert_command == NULL || *s->alert_command == '\0')
		return;
	if (ac->alert_sent)
		return;
	ac->alert_sent = 1;

	snprintf(uidbuf, sizeof(uidbuf), "%llu",
	    (unsigned long long)ac->peer_uid);
	snprintf(pidbuf, sizeof(pidbuf), "%ld", (long)ac->peer_pid);

	/*
	 * Environment is the alert interface: the configured command runs
	 * via /bin/sh -c and can forward these variables to an external
	 * SIEM/webhook/on-call script.
	 */
	{
		static char e_event[64], e_mode[32], e_user[256], e_home[PATH_MAX];
		static char e_ip[128], e_uid[64], e_pid[64], e_comm[128];
		static char e_host[1024], e_resolved[1024];
		static char e_cmd[AFP_JSON_MAX], e_reason[128], e_key[256];
		static char e_audit[PATH_MAX];
		char *envp[] = {
			e_event, e_mode, e_user, e_home, e_ip, e_uid, e_pid,
			e_comm, e_host, e_resolved, e_cmd, e_reason, e_key,
			e_audit, NULL
		};

		snprintf(e_event, sizeof(e_event), "AFP_EVENT=deny");
		snprintf(e_mode, sizeof(e_mode), "AFP_POLICY_MODE=%s",
		    afp_mode_name(s->mode));
		snprintf(e_user, sizeof(e_user), "AFP_USER=%s", s->user);
		snprintf(e_home, sizeof(e_home), "AFP_HOME=%s", s->home);
		snprintf(e_ip, sizeof(e_ip), "AFP_SOURCE_IP=%s", s->src_ip);
		snprintf(e_uid, sizeof(e_uid), "AFP_PEER_UID=%s", uidbuf);
		snprintf(e_pid, sizeof(e_pid), "AFP_PEER_PID=%s", pidbuf);
		snprintf(e_comm, sizeof(e_comm), "AFP_PEER_COMM=%s",
		    ac->peer_comm[0] ? ac->peer_comm : "");
		snprintf(e_host, sizeof(e_host), "AFP_TARGET_HOST=%s",
		    afp_conn_host(ac));
		snprintf(e_resolved, sizeof(e_resolved),
		    "AFP_RESOLVED_HOST=%s", ac->resolved ? ac->resolved : "");
		snprintf(e_cmd, sizeof(e_cmd), "AFP_COMMAND=%s",
		    afp_conn_command(ac));
		snprintf(e_reason, sizeof(e_reason), "AFP_REASON=%s",
		    reason ? reason : "");
		snprintf(e_key, sizeof(e_key), "AFP_KEY_FINGERPRINT=%s",
		    key_fp ? key_fp : "");
		snprintf(e_audit, sizeof(e_audit), "AFP_AUDIT_LOG=%s",
		    s->audit_log ? s->audit_log : "");

		pid = fork();
		if (pid == -1) {
			error_f("AgentForwardPolicy: fork alert command: %s",
			    strerror(errno));
			return;
		}
		if (pid == 0) {
			devfd = open(_PATH_DEVNULL, O_RDWR);
			if (devfd != -1) {
				dup2(devfd, STDIN_FILENO);
				dup2(devfd, STDOUT_FILENO);
				dup2(devfd, STDERR_FILENO);
				if (devfd > STDERR_FILENO)
					close(devfd);
			}
			execle("/bin/sh", "sh", "-c", s->alert_command,
			    (char *)NULL, envp);
			_exit(127);
		}
		/* Quick-reap if already done; otherwise the session SIGCHLD
		 * handler or init reaps the short-lived alert child. */
		(void)waitpid(pid, NULL, WNOHANG);
		debug_f("AgentForwardPolicy: alert command pid %ld reason %s",
		    (long)pid, reason ? reason : "");
	}
}

/* ------------------------------------------------------------------ */
/* Peer process identification                                         */
/* ------------------------------------------------------------------ */

static char *
afp_read_proc_file(const char *path, size_t maxlen)
{
	int fd;
	char *buf;
	ssize_t n;

	if ((fd = open(path, O_RDONLY|O_CLOEXEC)) == -1)
		return NULL;
	buf = xmalloc(maxlen + 1);
	n = read(fd, buf, maxlen);
	close(fd);
	if (n <= 0) {
		free(buf);
		return NULL;
	}
	buf[n] = '\0';
	return buf;
}

/*
 * Reconstruct target host and remote command from the peer ssh argv.
 * ssh(1) joins command arguments with single spaces when building the
 * exec request, so joining the NUL-separated argv the same way reproduces
 * the exact command string.
 */
static void
afp_parse_ssh_argv(struct afp_conn *ac)
{
	int i, k;
	size_t cmdlen = 0, off = 0;
	char *cmd;
	/* Short options that consume a separate following argument. */
	static const char need_arg[] = "pFlioJbcmewSEOQWDILR";

	if (ac->peer_argc < 1 || ac->peer_argv[0] == NULL)
		return;

	for (i = 1; i < ac->peer_argc; i++) {
		const char *a = ac->peer_argv[i];
		int j;

		if (a[0] != '-' || a[1] == '\0' || strcmp(a, "--") == 0)
			break;
		for (j = 1; a[j] != '\0'; j++) {
			if (strchr(need_arg, a[j]) == NULL)
				continue; /* boolean flag in a cluster */
			if (a[j + 1] == '\0' && i + 1 < ac->peer_argc)
				i++; /* value is the next argv element */
			break; /* attached value (-p2222) needs no skip */
		}
	}
	if (i >= ac->peer_argc)
		return;

	ac->peer_host = xstrdup(ac->peer_argv[i]);
	i++;
	for (k = i; k < ac->peer_argc; k++)
		cmdlen += strlen(ac->peer_argv[k]) + 1;
	if (cmdlen == 0) {
		ac->peer_command = xstrdup("");
		return;
	}
	cmd = xmalloc(cmdlen);
	for (k = i; k < ac->peer_argc; k++) {
		if (k > i)
			cmd[off++] = ' ';
		strlcpy(cmd + off, ac->peer_argv[k], cmdlen - off);
		off += strlen(ac->peer_argv[k]);
	}
	cmd[off] = '\0';
	ac->peer_command = cmd;
}

static void
afp_peer_gather(Channel *c, struct afp_conn *ac)
{
#ifdef SO_PEERCRED
	struct ucred cred;
	socklen_t clen = sizeof(cred);

	if (c->rfd != -1 &&
	    getsockopt(c->rfd, SOL_SOCKET, SO_PEERCRED, &cred, &clen) == 0) {
		ac->peer_uid = cred.uid;
		ac->peer_pid = cred.pid;
	}
#endif
	if (ac->peer_pid != 0) {
		char path[64];
		char *raw;

		snprintf(path, sizeof(path), "/proc/%ld/comm",
		    (long)ac->peer_pid);
		if ((raw = afp_read_proc_file(path,
		    sizeof(ac->peer_comm) - 1)) != NULL) {
			raw[strcspn(raw, "\r\n")] = '\0';
			strlcpy(ac->peer_comm, raw, sizeof(ac->peer_comm));
			free(raw);
		}
		snprintf(path, sizeof(path), "/proc/%ld/cmdline",
		    (long)ac->peer_pid);
		{
			int cfd = open(path, O_RDONLY|O_CLOEXEC);
			if (cfd != -1) {
				char cmdbuf[AFP_PROC_READ_MAX + 1];
				ssize_t rn = read(cfd, cmdbuf,
				    sizeof(cmdbuf) - 1);
				close(cfd);
				if (rn > 0) {
					int argc = 0, idx;
					char *p;

					cmdbuf[rn] = '\0';
					/* cmdline is NUL-separated; walk the
					 * whole read length, not strlen. */
					for (p = cmdbuf; p < cmdbuf + rn;) {
						if (*p != '\0')
							argc++;
						p += strlen(p) + 1;
						if (p >= cmdbuf + rn)
							break;
					}
					if (argc > 0) {
						ac->peer_argv = xcalloc(
						    (size_t)argc + 1,
						    sizeof(*ac->peer_argv));
						ac->peer_argc = argc;
						idx = 0;
						p = cmdbuf;
						while (idx < argc &&
						    p < cmdbuf + rn) {
							ac->peer_argv[idx++] =
							    xstrdup(p);
							p += strlen(p) + 1;
						}
					}
				}
			}
		}
	}

	if (ac->peer_argc > 0 && ac->peer_argv[0] != NULL) {
		const char *base = strrchr(ac->peer_argv[0], '/');

		base = base != NULL ? base + 1 : ac->peer_argv[0];
		if (strcmp(base, "ssh") == 0) {
			ac->peer_is_ssh = 1;
			afp_parse_ssh_argv(ac);
		} else {
			debug3_f("agent peer is non-ssh client \"%s\" "
			    "(comm=\"%s\")", ac->peer_argv[0],
			    ac->peer_comm);
		}
	}
}

/* ------------------------------------------------------------------ */
/* Policy evaluation                                                   */
/* ------------------------------------------------------------------ */

static char *
afp_join_patterns(char **arr, u_int n)
{
	char *joined;
	size_t total = 0;
	u_int i;

	if (n == 0 || arr == NULL)
		return NULL;
	for (i = 0; i < n; i++)
		if (arr[i] != NULL)
			total += strlen(arr[i]) + 1;
	joined = xmalloc(total + 1);
	joined[0] = '\0';
	for (i = 0; i < n; i++) {
		if (arr[i] == NULL)
			continue;
		if (joined[0] != '\0')
			strlcat(joined, ",", total + 1);
		strlcat(joined, arr[i], total + 1);
	}
	return joined;
}

/*
 * Returns NULL when the context is authorised, otherwise a stable reason
 * code.  Pattern lists use the same glob/negation engine as AllowUsers.
 */
static const char *
afp_evaluate(struct afp_conn *ac)
{
	struct afp_session *s = ac->pol;
	const char *host = afp_conn_host(ac);
	const char *command = afp_conn_command(ac);
	int hm, cm;

	if (s->mode == AGENT_FWD_POLICY_OFF)
		return AFP_REASON_OK;

	if (s->host_patterns == NULL && s->command_patterns == NULL) {
		/* No explicit rules: in enforce mode still refuse clients
		 * that cannot identify themselves as an ssh hop. */
		if (s->mode == AGENT_FWD_POLICY_ENFORCE &&
		    ac->ctx_source == AFP_CTX_NONE && !ac->peer_is_ssh)
			return AFP_REASON_UNKNOWN_CLIENT;
		return AFP_REASON_OK;
	}

	if (s->host_patterns != NULL) {
		if (*host == '\0')
			return AFP_REASON_NO_CONTEXT;
		hm = match_pattern_list(host, s->host_patterns, 1);
		if (hm != 1 && ac->resolved != NULL && *ac->resolved != '\0')
			hm = match_pattern_list(ac->resolved,
			    s->host_patterns, 1);
		if (hm != 1)
			return AFP_REASON_HOST_NOT_ALLOWED;
	}

	if (s->command_patterns != NULL) {
		if (command == NULL)
			return AFP_REASON_NO_CONTEXT;
		cm = match_pattern_list(command, s->command_patterns, 0);
		if (cm != 1)
			return AFP_REASON_COMMAND_NOT_ALLOWED;
	}

	if (ac->ctx_source == AFP_CTX_NONE && !ac->peer_is_ssh)
		return AFP_REASON_UNKNOWN_CLIENT;

	return AFP_REASON_OK;
}

/* ------------------------------------------------------------------ */
/* Agent message framing and filtering                                */
/* ------------------------------------------------------------------ */

static void
afp_send_status(Channel *c, u_char status)
{
	u_char reply[5];

	POKE_U32(reply, 1);
	reply[4] = status;
	if (sshbuf_put(c->output, reply, sizeof(reply)) != 0)
		fatal_f("sshbuf_put agent status reply");
}

/*
 * Handle the policy context extension.  Consumes the frame and always
 * answers the extension handshake; policy enforcement happens on the
 * subsequent sign requests.
 */
static void
afp_handle_context(Channel *c, struct afp_conn *ac,
    const u_char *body, size_t blen)
{
	struct sshbuf *m;
	u_char type;
	char *name = NULL, *host = NULL, *command = NULL, *resolved = NULL;
	u_int version = 0;
	const char *reason;
	int r;

	if ((m = sshbuf_new()) == NULL) {
		afp_send_status(c, SSH_AGENT_FAILURE);
		return;
	}
	if ((r = sshbuf_put(m, body, blen)) != 0 ||
	    (r = sshbuf_get_u8(m, &type)) != 0 ||
	    (r = sshbuf_get_cstring(m, &name, NULL)) != 0 ||
	    strcmp(name, AGENT_FWD_POLICY_EXT) != 0) {
		/* Not our extension (the caller only routes ours here). */
		sshbuf_free(m);
		return;
	}

	if ((r = sshbuf_get_u32(m, &version)) != 0 ||
	    (r = sshbuf_get_cstring(m, &host, NULL)) != 0 ||
	    (r = sshbuf_get_cstring(m, &command, NULL)) != 0 ||
	    (r = sshbuf_get_cstring(m, &resolved, NULL)) != 0) {
		error_f("AgentForwardPolicy: malformed context extension");
		afp_audit(ac, "agent_forward_context", "deny",
		    AFP_REASON_BAD_MESSAGE, NULL, NULL);
		afp_send_status(c, SSH_AGENT_FAILURE);
		goto out;
	}

	free(ac->host);
	free(ac->command);
	free(ac->resolved);
	ac->host = host;
	ac->command = command;
	ac->resolved = resolved;
	host = command = resolved = NULL; /* transferred */
	ac->ctx_source = AFP_CTX_CLIENT;

	reason = afp_evaluate(ac);
	if (strcmp(reason, AFP_REASON_OK) != 0) {
		afp_audit(ac, "agent_forward_context", "deny", reason,
		    NULL, NULL);
		afp_run_alert(ac, reason, NULL);
	} else {
		afp_audit(ac, "agent_forward_context", "allow",
		    AFP_REASON_OK, NULL, NULL);
	}
	afp_send_status(c, SSH_AGENT_SUCCESS);
 out:
	free(name);
	free(host);
	free(command);
	free(resolved);
	sshbuf_free(m);
}

/*
 * Handle an SSH2_AGENTC_SIGN_REQUEST.  Returns 1 if the original frame
 * must be forwarded to the real agent, 0 if it was blocked locally.
 */
static int
afp_handle_sign(Channel *c, struct afp_conn *ac,
    const u_char *body, size_t blen)
{
	struct sshbuf *m;
	u_char type;
	u_char *blob = NULL;
	size_t bloblen = 0;
	struct sshkey *key = NULL;
	char *fp = NULL, *ktype = NULL;
	const char *reason;
	int r, denied;

	if (ac->ctx_source == AFP_CTX_NONE) {
		/* No explicit context: fall back to peer argv metadata. */
		if (ac->peer_is_ssh && ac->peer_host != NULL) {
			ac->host = xstrdup(ac->peer_host);
			ac->command = xstrdup(ac->peer_command != NULL ?
			    ac->peer_command : "");
			ac->ctx_source = AFP_CTX_PEER;
		}
	}

	if ((m = sshbuf_new()) == NULL)
		goto block;
	if ((r = sshbuf_put(m, body, blen)) != 0 ||
	    (r = sshbuf_get_u8(m, &type)) != 0 ||
	    (r = sshbuf_get_string(m, &blob, &bloblen)) != 0)
		goto out;

	if (sshkey_from_blob(blob, bloblen, &key) == 0) {
		ktype = xstrdup(sshkey_type(key));
		fp = sshkey_fingerprint(key, SSH_FP_HASH_DEFAULT,
		    SSH_FP_DEFAULT);
	} else {
		debug_f("AgentForwardPolicy: unparsable sign key blob");
	}

	ac->num_sign++;
	reason = afp_evaluate(ac);
	denied = strcmp(reason, AFP_REASON_OK) != 0;

	if (denied && ac->pol->mode == AGENT_FWD_POLICY_ENFORCE) {
		/*
		 * Block the signature: consume the request and answer with
		 * an agent failure so the client authentication fails
		 * cleanly and the real agent never sees the request.
		 */
		ac->num_deny++;
		afp_audit(ac, "agent_key_sign", "deny", reason, ktype, fp);
		afp_run_alert(ac, reason, fp);
		afp_send_status(c, SSH_AGENT_FAILURE);
		goto out_block;
	}

	if (denied) {
		/* Audit-only mode: record the would-be denial but relay. */
		afp_audit(ac, "agent_key_sign", "deny", reason, ktype, fp);
		afp_run_alert(ac, reason, fp);
	} else {
		afp_audit(ac, "agent_key_sign", "allow", AFP_REASON_OK,
		    ktype, fp);
	}
 out:
	free(blob);
	free(ktype);
	free(fp);
	sshkey_free(key);
	sshbuf_free(m);
	return 1;

 out_block:
	free(blob);
	free(ktype);
	free(fp);
	sshkey_free(key);
	sshbuf_free(m);
	return 0;

 block:
	/* Allocation failure: fail closed. */
	afp_send_status(c, SSH_AGENT_FAILURE);
	return 0;
}

/*
 * Process all complete agent frames in the reassembly buffer.  Frames
 * that must reach the real agent are copied into c->input; blocked sign
 * requests are answered in-band and dropped.
 */
static void
afp_process_frames(struct ssh *ssh, Channel *c, struct afp_conn *ac)
{
	while (sshbuf_len(ac->in) >= 4) {
		const u_char *hdr = sshbuf_ptr(ac->in);
		u_int mlen = (hdr[0] << 24) | (hdr[1] << 16) |
		    (hdr[2] << 8) | hdr[3];
		u_char *frame;
		u_char mtype;
		size_t total;

		if (mlen < 1 || mlen > AFP_MAX_MSG_LEN) {
			error_f("AgentForwardPolicy: agent message length "
			    "out of range (%u), closing connection", mlen);
			afp_audit(ac, "agent_protocol_error", "deny",
			    AFP_REASON_BAD_MESSAGE, NULL, NULL);
			chan_mark_dead(ssh, c);
			return;
		}
		total = (size_t)mlen + 4;
		if (sshbuf_len(ac->in) < total)
			break; /* wait for the rest of the frame */

		frame = xmalloc(total);
		if (sshbuf_get(ac->in, frame, total) != 0)
			fatal_f("sshbuf_get frame");
		mtype = frame[4];

		if (mtype == SSH_AGENTC_EXTENSION) {
			struct sshbuf *probe;
			u_char ptype;
			char *name = NULL;
			int ours = 0;

			if ((probe = sshbuf_new()) != NULL) {
				if (sshbuf_put(probe, frame + 4, mlen) == 0 &&
				    sshbuf_get_u8(probe, &ptype) == 0 &&
				    sshbuf_get_cstring(probe, &name, NULL) == 0)
					ours = strcmp(name,
					    AGENT_FWD_POLICY_EXT) == 0;
				free(name);
				sshbuf_free(probe);
			}
			if (ours) {
				afp_handle_context(c, ac, frame + 4, mlen);
				free(frame);
				continue; /* consumed, never forwarded */
			}
			if (sshbuf_put(c->input, frame, total) != 0)
				fatal_f("forward extension frame");
		} else if (mtype == SSH2_AGENTC_SIGN_REQUEST) {
			if (afp_handle_sign(c, ac, frame + 4, mlen)) {
				if (sshbuf_put(c->input, frame, total) != 0)
					fatal_f("forward sign frame");
			}
		} else {
			/* All other agent requests pass through untouched. */
			if (sshbuf_put(c->input, frame, total) != 0)
				fatal_f("forward agent frame");
		}
		free(frame);
	}
}

static int
afp_infilter(struct ssh *ssh, Channel *c, char *buf, int len)
{
	struct afp_conn *ac = c->filter_ctx;

	if (ac == NULL) {
		if (len > 0 && sshbuf_put(c->input, buf, (size_t)len) != 0)
			fatal_f("sshbuf_put passthrough");
		return 0;
	}
	if (len > 0 && sshbuf_put(ac->in, buf, (size_t)len) != 0)
		fatal_f("sshbuf_put reassembly");
	afp_process_frames(ssh, c, ac);
	return 0;
}

static void
afp_cleanup(struct ssh *ssh, int id, void *ctx)
{
	struct afp_conn *ac = ctx;
	int i;

	(void)ssh;
	(void)id;
	if (ac == NULL)
		return;
	sshbuf_free(ac->in);
	free(ac->host);
	free(ac->command);
	free(ac->resolved);
	free(ac->peer_host);
	free(ac->peer_command);
	if (ac->peer_argv != NULL) {
		for (i = 0; i < ac->peer_argc; i++)
			free(ac->peer_argv[i]);
		free(ac->peer_argv);
	}
	free(ac);
}

/* ------------------------------------------------------------------ */
/* Public API                                                         */
/* ------------------------------------------------------------------ */

void
agent_fwd_session_init(const struct ServerOptions *o, const char *user,
    const char *home, const char *src_ip)
{
	struct afp_session *s;

	if (o == NULL || o->agent_fwd_policy == AGENT_FWD_POLICY_OFF) {
		/* Feature dormant: channels.c attaches no filter. */
		afp_sess = NULL;
		return;
	}

	s = xcalloc(1, sizeof(*s));
	s->mode = o->agent_fwd_policy;
	s->user = xstrdup(user != NULL && *user ? user : "unknown");
	s->home = xstrdup(home != NULL ? home : "");
	s->src_ip = xstrdup(src_ip != NULL ? src_ip : "");
	s->audit_log = o->agent_fwd_audit_log != NULL ?
	    xstrdup(o->agent_fwd_audit_log) : NULL;
	s->alert_command = o->agent_fwd_alert_command != NULL ?
	    xstrdup(o->agent_fwd_alert_command) : NULL;
	s->host_patterns = afp_join_patterns(o->agent_fwd_allow_hosts,
	    o->num_agent_fwd_allow_hosts);
	s->command_patterns = afp_join_patterns(o->agent_fwd_allow_commands,
	    o->num_agent_fwd_allow_commands);
	s->num_host_rules = o->num_agent_fwd_allow_hosts;
	s->num_command_rules = o->num_agent_fwd_allow_commands;
	afp_sess = s;

	logit("AgentForwardPolicy: boundary active mode=%s user=%s "
	    "source=%s host-rules=%u command-rules=%u audit=%s alert=%s",
	    afp_mode_name(s->mode), s->user, s->src_ip,
	    s->num_host_rules, s->num_command_rules,
	    s->audit_log != NULL ? s->audit_log : "<syslog>",
	    s->alert_command != NULL ? "configured" : "<none>");
}

void
agent_fwd_attach(struct ssh *ssh, Channel *c)
{
	struct afp_conn *ac;

	if (afp_sess == NULL || c == NULL)
		return;

	ac = xcalloc(1, sizeof(*ac));
	ac->pol = afp_sess;
	ac->in = sshbuf_new();

	afp_peer_gather(c, ac);
	channel_register_filter(ssh, c->self, afp_infilter, NULL,
	    afp_cleanup, ac);

	afp_audit(ac, "agent_forward_connect", "info", AFP_REASON_OK,
	    NULL, NULL);
	debug_f("AgentForwardPolicy: filter attached to channel %d "
	    "(mode=%s peer pid=%ld uid=%llu comm=\"%s\" ssh=%d)",
	    c->self, afp_mode_name(afp_sess->mode), (long)ac->peer_pid,
	    (unsigned long long)ac->peer_uid, ac->peer_comm,
	    ac->peer_is_ssh);
}
