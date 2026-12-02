/* $OpenSSH$ */
/*
 * Agent forwarding policy boundary (sshd_config side).
 *
 * The agent socket created by sshd for a forwarded agent is the single
 * chokepoint through which every key use by a process logged into the
 * jump host passes.  This module attaches a stateful filter to each
 * accepted agent connection, evaluates a per-session policy built from
 * the (Match-resolved) sshd_config, records usage as JSON lines and
 * invokes an alert command on policy violations.
 */

#ifndef AGENTPOLICY_H
#define AGENTPOLICY_H

struct ssh;
struct Channel;
struct ServerOptions;

/* AgentForwardPolicy modes. */
#define AGENT_FWD_POLICY_OFF		0	/* feature disabled (default) */
#define AGENT_FWD_POLICY_AUDIT		1	/* log decisions, never block */
#define AGENT_FWD_POLICY_ENFORCE	2	/* block out-of-policy key use */

/* Reason codes recorded in audit/alert events. */
#define AFP_REASON_OK			"ok"
#define AFP_REASON_DISABLED		"policy-disabled"
#define AFP_REASON_NO_CONTEXT		"no-context"
#define AFP_REASON_UNKNOWN_CLIENT	"unrecognized-agent-client"
#define AFP_REASON_HOST_NOT_ALLOWED	"host-not-allowed"
#define AFP_REASON_COMMAND_NOT_ALLOWED	"command-not-allowed"
#define AFP_REASON_BAD_MESSAGE		"malformed-agent-message"

/*
 * Build the process-wide policy snapshot for the forwarded-agent
 * listener of the current session.  Called once after the agent socket
 * has been created, with the Match-processed server options and the
 * authenticated session identity.
 */
void	agent_fwd_session_init(const struct ServerOptions *o,
    const char *user, const char *home, const char *src_ip);

/*
 * Attach the policy filter to a freshly accepted agent-connection
 * channel.  No-op when the feature is disabled or no session snapshot
 * exists (e.g. the generic channel code linked into the ssh client).
 */
void	agent_fwd_attach(struct ssh *ssh, struct Channel *c);

#endif /* AGENTPOLICY_H */
