# Agent Forwarding Policy Boundary for OpenSSH

## Problem

When a jump/bastion host has `AllowAgentForwarding yes` and a user connects
with `ssh -A`, the operator's ssh-agent (on their laptop) is reachable
through a Unix socket on the bastion.  Every process running as that
session user — a second-hop `ssh`, a compromised service, another session
of a shared account, or a hand-written agent client — can ask the
forwarded agent to sign arbitrary data, i.e. borrow the private key
without ever seeing it.  Upstream OpenSSH offers per-key host binding
(`ssh-add -h`, `session-bind@openssh.com`), but that is configured by the
key owner on the client and does not give the bastion administrator a
server-side boundary, command restrictions, or usage records/alerts.

This change adds an **sshd_config-side policy enforcement point** on the
forwarded-agent relay: each connection to the agent socket created by
`sshd` passes through a stateful filter that knows the target host and
remote command of the second-hop use, evaluates an administrator policy,
records every decision as JSON Lines, and fires an alert command on
violations.  The feature is dormant unless `AgentForwardPolicy` is set, so
existing `sshd_config` files and behaviour are unchanged.

## Configuration (`sshd_config`)

```sshconfig
# off (default) = upstream behaviour; audit = log/alert only;
# enforce = reject out-of-policy signing requests.
AgentForwardPolicy enforce

# Allowed target hosts for the second hop (glob patterns, comma lists,
# '!' negation, repeated directives; Match-capable).
AgentForwardAllowHosts app-*.example.com web-01

# Allowed remote command strings (glob against the exact exec command;
# quote patterns containing spaces; repeated directives accumulate).
AgentForwardAllowCommands uptime
AgentForwardAllowCommands whoami
AgentForwardAllowCommands "systemctl status *"

# JSON Lines usage/audit record (mode 0600, append; absolute path advised).
AgentForwardAuditLog /var/log/ssh-agent-forward-policy.jsonl

# Command run via /bin/sh -c on each denied connection; context is passed
# in AFP_* environment variables (see sshd_config(5)).
AgentForwardAlertCommand /usr/local/bin/afp-alert.sh

# Works inside Match blocks, e.g. restrict the shared ops account more
# tightly than ordinary users:
Match User ops
    AgentForwardPolicy enforce
    AgentForwardAllowHosts ops-*.internal
    AgentForwardAllowCommands "sudo systemctl status *"
Match all
```

All directives use the standard servconf X-macro machinery, so they are
parsed by `sshd -t`, dumped by `sshd -T` (including `-C user=...` Match
evaluation), serialised across the sshd/sshd-session/sshd-auth processes,
and honoured in `Match` blocks exactly like `AllowAgentForwarding`.

## How context is obtained

1. **Client extension (primary).**  The patched `ssh(1)` sends an
   `agent-forward-policy-context@openssh.com` agent extension on each agent
   connection, carrying the destination as invoked (`options.host_arg`),
   the exact remote command string (the joined CLI/`RemoteCommand`), and
   the resolved host name.  The `sshd` filter consumes the extension; it is
   never forwarded to the real agent.  A stock agent rejects the unknown
   extension and the client ignores that failure.
2. **Peer process metadata (fallback).**  For unmodified clients and raw
   agent speakers, the filter reads `SO_PEERCRED` and
   `/proc/<pid>/comm` + `/proc/<pid>/cmdline`, reconstructs the `ssh`
   destination and command argv (joined with spaces exactly as `ssh`
   builds the exec request).  Clients whose executable is not `ssh` (for
   example `python3`, `socat`, a custom signer) have no host/command
   context and are denied in `enforce` mode when rules exist.

## Enforcement semantics

- The filter frames the agent protocol stream on the accepted agent
  channel.  Context extensions are intercepted; `SSH2_AGENTC_SIGN_REQUEST`
  messages are parsed to extract the key type and SHA-256 fingerprint.
- In `enforce` mode a sign request is forwarded to the real agent only
  when the context matches every configured dimension: host patterns (or
  the resolved host) and command patterns.  Otherwise the request is
  dropped and an `SSH_AGENT_FAILURE` is synthesised back to the caller, so
  the second-hop authentication fails with `agent refused operation` /
  `Permission denied (publickey)` and the real key agent never signs.
- In `audit` mode the same evaluation and logging/alarming happens but
  every request is relayed.
- One alert is raised per agent connection (one per second-hop `ssh`
  invocation) to avoid alert storms while every signing attempt still
  gets an audit record.
- All other agent operations (identity listing, add/remove, lock,
  `session-bind`, …) are relayed unchanged.

## Audit record schema (JSON Lines)

Each line is one JSON object with fields such as:

```json
{"time":"2026-12-03T00:47:41.123+08:00","event":"agent_key_sign",
 "policy_mode":"enforce","decision":"deny","reason":"host-not-allowed",
 "user":"dev","source_ip":"127.0.0.1","context_source":"client-extension",
 "target_host":"db-1","resolved_host":"127.0.0.1","command":"true",
 "peer_uid":1000,"peer_pid":2061474,"peer_comm":"ssh","peer_ssh":true,
 "key_type":"ED25519","key_fingerprint":"SHA256:9yDy..."}
```

`event` values: `agent_forward_connect`, `agent_forward_context`,
`agent_key_sign`, `agent_protocol_error`.  `reason` values include
`ok`, `no-context`, `unrecognized-agent-client`, `host-not-allowed`,
`command-not-allowed`, `malformed-agent-message`.  The same decisions are
emitted to the ordinary sshd log with an `AgentForwardPolicy` prefix for
syslog/journald ingestion.

The alert command receives the same context as `AFP_*` environment
variables (see `sshd_config(5)`); an example alert hook:

```sh
#!/bin/sh
# /usr/local/bin/afp-alert.sh — forward to SIEM/webhook
logger -t afp-alert "$AFP_REASON user=$AFP_USER host=$AFP_TARGET_HOST \
cmd=$AFP_COMMAND peer=$AFP_PEER_COMM pid=$AFP_PEER_PID key=$AFP_KEY_FINGERPRINT"
curl -fsS -X POST "$SIEM_WEBHOOK" --data-urlencode "reason=$AFP_REASON" \
  --data-urlencode "host=$AFP_TARGET_HOST" --data-urlencode "cmd=$AFP_COMMAND" \
  --data-urlencode "key=$AFP_KEY_FINGERPRINT" &
```

## Acceptance (3 forwarding scenarios + authorised control)

`regress/agent-fwd-policy.sh` builds a local topology (laptop agent with
the operator key, one policy-enabled bastion `sshd`, two target `sshd`
instances and a small raw agent-protocol signer) and asserts:

1. **Authorised use unaffected** — `ssh app-1 uptime` succeeds end-to-end
   via the forwarded key and an `allow` `agent_key_sign` record with the
   operator fingerprint is written.
2. **Unauthorised target host** — `ssh db-1 true` is rejected
   (`host-not-allowed`), the client fails publickey auth, a deny record
   and an alert are produced.
3. **Unauthorised command** — `ssh app-1 'reboot --force'` is rejected
   (`command-not-allowed`) with audit + alert.
4. **Direct socket abuse** — a non-ssh client speaking the agent protocol
   (`rawclient`) is rejected with `SIGN_DENIED type=5` (`no-context`,
   peer comm recorded) and audited/alerted.

Run it standalone:

```sh
./configure && make -j$(nproc)
sh regress/agent-fwd-policy.sh
```

or through the regression harness:

```sh
make -C regress agent-fwd-policy   # or add agent-fwd-policy to LTESTS and run make t-exec
```

The script also verifies `sshd -T`/`-C` Match handling and validates the
JSONL output with Python when available.  The upstream `regress/agent.sh`
and `regress/agent-restrict.sh` suites pass with the change, confirming
default behaviour and the existing `session-bind` host-key binding are
unaffected.

## Security notes and boundaries

- The Unix agent socket is created in a `0700` directory with a `0600`
  socket owned by the session user (default `AgentSocketPath user:~/.ssh/agent`);
  the policy layer mediates **uses** of that socket by processes running
  as the same user, which is exactly the "anyone who can log into the
  bastion as this account can borrow the key" threat.  Keep socket
  directories and audit logs on secure filesystems and ship the JSONL to
  a central collector.
- Peer argv metadata is spoofable by a malicious peer process that rewrites
  its own argv; the explicit client extension is authoritative for patched
  `ssh`.  For a stronger guarantee against a fully malicious same-user
  process, combine this feature with upstream key host-binding
  (`ssh-add -h`, `session-bind`) and least-privilege bastion accounts; the
  two mechanisms are complementary.
- The alert command runs as the authenticated session user.  For tamper
  resistant alerting/audit, use a helper invoked via sudo/setuid or an
  `AgentForwardAuditLog` on a remote/append-only mount collected by a
  privileged agent.
- `AgentForwardPolicy off` (the default) performs no filtering and adds no
  per-message overhead beyond an unused attach check.
