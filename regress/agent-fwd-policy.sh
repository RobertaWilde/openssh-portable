#	$OpenSSH$
#	Placed in the Public Domain.

# Acceptance test for the sshd-side agent-forwarding policy boundary:
#   AgentForwardPolicy {off,audit,enforce}
#   AgentForwardAllowHosts / AgentForwardAllowCommands
#   AgentForwardAuditLog / AgentForwardAlertCommand
#
# Topology (all local, unprivileged):
#   laptop ssh-agent (holds the operator key)
#       ^ forwarded over `ssh -A`
#   bastion sshd  (policy filter on the forwarded agent socket)
#       |-- inner ssh app-1 'uptime'            -> app sshd  (allowed)
#       |-- inner ssh db-1 true                 -> db sshd   (host denied)
#       |-- inner ssh app-1 'reboot --force'   -> app sshd  (command denied)
#       |-- raw agent protocol signer           -> no context (client denied)
#       `-- stock /usr/bin/ssh (no context ext) -> peer argv fallback
#            app-1 uptime allowed / db-1 denied
#
# Every denial must fail the key use, produce a JSONL audit record and fire
# the alert command; the authorised hop must succeed and be recorded allow.

tid="agent-forward-policy"

# Locate the OpenSSH build tree.  When run standalone $0 is this script;
# when sourced by regress/test-exec.sh, $SCRIPT points at this file and
# BUILDDIR may be provided by the top-level Makefile.
if [ -n "${BUILDDIR:-}" ]; then
	B=$BUILDDIR
elif [ -n "${SCRIPT:-}" ]; then
	B=$(CDPATH= cd -- "$(dirname -- "$SCRIPT")/.." && pwd)
else
	B=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
fi
CC=${CC:-cc}
SYS_SSH=${SYS_SSH:-/usr/bin/ssh}

# When sourced by regress/test-exec.sh, OBJ and the tool paths are supplied.
if [ -z "${OBJ:-}" ]; then
	OBJ=$(mktemp -d "${TMPDIR:-/tmp}/afp-policy.XXXXXX")
	STANDALONE=1
	SSH=${SSH:-$B/ssh}
	SSHD=${SSHD:-$B/sshd}
	SSHAGENT=${SSHAGENT:-$B/ssh-agent}
	SSHADD=${SSHADD:-$B/ssh-add}
	SSHKEYGEN=${SSHKEYGEN:-$B/ssh-keygen}
	SSHD_SESSION=${SSHD_SESSION:-$B/sshd-session}
	SSHD_AUTH=${SSHD_AUTH:-$B/sshd-auth}
	if ! command -v fail >/dev/null 2>&1; then
		RESULT=0
		fail() { echo "FAIL: $*"; RESULT=1; }
		verbose() { echo "$*"; }
		fatal() { echo "FATAL: $*" >&2; afp_cleanup; exit 1; }
	fi
else
	STANDALONE=0
fi

W=$OBJ/afp-policy
USER_NAME=$(id -un)

# Pick three nearby high ports from the shell pid (good enough for a local
# single-run regression; sshd -t/start failure is reported explicitly).
P_BASE=$(( ( $$ %  20000 ) + 30000 ))
P_B=$P_BASE
P_APP=$((P_BASE + 1))
P_DB=$((P_BASE + 2))

AGENT_PID=""

afp_cleanup() {
	for pf in "$W"/*.pid; do
		[ -f "$pf" ] || continue
		kill "$(cat "$pf" 2>/dev/null)" 2>/dev/null
	done
	if [ -n "$AGENT_PID" ]; then
		kill "$AGENT_PID" 2>/dev/null
	fi
}
trap afp_cleanup EXIT
trap 'afp_cleanup; exit 130' INT TERM

rm -rf "$W" 2>/dev/null || true
mkdir -p "$W/fakehome/.ssh" || fatal "cannot create $W"
chmod 700 "$W"

verbose "$tid: workdir=$W ports=$P_B,$P_APP,$P_DB user=$USER_NAME"

# ------------------------------------------------------------------
# Build the tiny raw agent-protocol signer used for scenario 4.
# It connects to the forwarded agent socket, lists nothing and directly
# issues SSH2_AGENTC_SIGN_REQUEST with the operator key blob.
# ------------------------------------------------------------------
cat > "$W/rawclient.c" <<'RAWEOF'
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int
b64val(char c)
{
	if (c >= 'A' && c <= 'Z') return c - 'A';
	if (c >= 'a' && c <= 'z') return c - 'a' + 26;
	if (c >= '0' && c <= '9') return c - '0' + 52;
	if (c == '+') return 62;
	if (c == '/') return 63;
	return -1;
}

static unsigned char *
b64decode(const char *s, size_t slen, size_t *outlen)
{
	size_t cap = slen * 3 / 4 + 4, n = 0, i;
	unsigned char *out = malloc(cap);
	int quartet[4], q = 0;
	*outlen = 0;
	if (out == NULL)
		return NULL;
	for (i = 0; i < slen; i++) {
		int v = b64val(s[i]);
		if (v < 0)
			continue;
		quartet[q++] = v;
		if (q == 4) {
			out[n++] = (unsigned char)((quartet[0] << 2) |
			    (quartet[1] >> 4));
			out[n++] = (unsigned char)((quartet[1] << 4) |
			    (quartet[2] >> 2));
			out[n++] = (unsigned char)((quartet[2] << 6) |
			    quartet[3]);
			q = 0;
		}
	}
	if (q == 2) {
		out[n++] = (unsigned char)((quartet[0] << 2) |
		    (quartet[1] >> 4));
	} else if (q == 3) {
		out[n++] = (unsigned char)((quartet[0] << 2) |
		    (quartet[1] >> 4));
		out[n++] = (unsigned char)((quartet[1] << 4) |
		    (quartet[2] >> 2));
	}
	*outlen = n;
	return out;
}

static int
write_all(int fd, const void *buf, size_t len)
{
	const unsigned char *p = buf;
	while (len) {
		ssize_t n = write(fd, p, len);
		if (n <= 0)
			return -1;
		p += n;
		len -= (size_t)n;
	}
	return 0;
}

static int
read_all(int fd, void *buf, size_t len)
{
	unsigned char *p = buf;
	while (len) {
		ssize_t n = read(fd, p, len);
		if (n <= 0)
			return -1;
		p += n;
		len -= (size_t)n;
	}
	return 0;
}

static void
put_u32(unsigned char **p, unsigned int v)
{
	(*p)[0] = (unsigned char)(v >> 24);
	(*p)[1] = (unsigned char)(v >> 16);
	(*p)[2] = (unsigned char)(v >> 8);
	(*p)[3] = (unsigned char)v;
	*p += 4;
}

int
main(int argc, char **argv)
{
	int fd;
	struct sockaddr_un sa;
	FILE *f;
	char line[8192], *tok;
	unsigned char *blob, *msg, *p;
	size_t bloblen, msglen, datalen = 8;
	unsigned char data[8] = { 'p','o','l','i','c','y','-','x' };
	unsigned char rlen[4], rtype;
	unsigned int rl;

	if (argc != 3) {
		fprintf(stderr, "usage: %s SOCKET PUBKEY\n", argv[0]);
		return 2;
	}
	f = fopen(argv[2], "r");
	if (f == NULL || fgets(line, sizeof(line), f) == NULL) {
		perror("pubkey");
		return 2;
	}
	fclose(f);
	tok = strtok(line, " \t\r\n");	/* key type */
	tok = strtok(NULL, " \t\r\n");	/* base64 blob */
	if (tok == NULL) {
		fprintf(stderr, "bad pubkey\n");
		return 2;
	}
	blob = b64decode(tok, strlen(tok), &bloblen);
	if (blob == NULL)
		return 2;

	fd = socket(AF_UNIX, SOCK_STREAM, 0);
	if (fd < 0) {
		perror("socket");
		return 3;
	}
	memset(&sa, 0, sizeof(sa));
	sa.sun_family = AF_UNIX;
	strncpy(sa.sun_path, argv[1], sizeof(sa.sun_path) - 1);
	if (connect(fd, (struct sockaddr *)&sa, sizeof(sa)) < 0) {
		perror("connect agent socket");
		return 3;
	}

	/* body: u8 type=13, string keyblob, string data, u32 flags=0 */
	msglen = 1 + 4 + bloblen + 4 + datalen + 4;
	msg = calloc(1, 4 + msglen);
	if (msg == NULL)
		return 4;
	p = msg;
	put_u32(&p, (unsigned int)msglen);
	*p++ = 13; /* SSH2_AGENTC_SIGN_REQUEST */
	put_u32(&p, (unsigned int)bloblen);
	memcpy(p, blob, bloblen);
	p += bloblen;
	put_u32(&p, (unsigned int)datalen);
	memcpy(p, data, datalen);
	p += datalen;
	put_u32(&p, 0); /* flags */

	if (write_all(fd, msg, 4 + msglen) < 0) {
		perror("write request");
		return 4;
	}
	if (read_all(fd, rlen, 4) < 0) {
		fprintf(stderr, "agent closed connection\n");
		return 1;
	}
	rl = ((unsigned int)rlen[0] << 24) | ((unsigned int)rlen[1] << 16) |
	    ((unsigned int)rlen[2] << 8) | rlen[3];
	if (rl < 1 || rl > 256 * 1024 || read_all(fd, &rtype, 1) < 0) {
		printf("SIGN_DENIED type=? (no reply)\n");
		return 1;
	}
	if (rtype == 14) { /* SSH2_AGENT_SIGN_RESPONSE */
		printf("SIGN_OK\n");
		return 0;
	}
	printf("SIGN_DENIED type=%u\n", rtype);
	return 1;
}
RAWEOF

$CC -O2 -Wall -Wextra -o "$W/rawclient" "$W/rawclient.c" || fatal "rawclient build failed"

# ------------------------------------------------------------------
# Keys: operator key lives only in the forwarded agent; client key is
# used for the outer `ssh -A` hop to the bastion; three host keys.
# ------------------------------------------------------------------
$SSHKEYGEN -q -t ed25519 -N '' -C operator -f "$W/op_key" || fatal "op keygen"
$SSHKEYGEN -q -t ed25519 -N '' -C client   -f "$W/client_key" || fatal "client keygen"
$SSHKEYGEN -q -t ed25519 -N '' -C host_b   -f "$W/host_b" || fatal "bastion hostkey"
$SSHKEYGEN -q -t ed25519 -N '' -C host_app -f "$W/host_app" || fatal "app hostkey"
$SSHKEYGEN -q -t ed25519 -N '' -C host_db   -f "$W/host_db" || fatal "db hostkey"
chmod 600 "$W"/op_key "$W"/client_key "$W"/host_b "$W"/host_app "$W"/host_db

cp "$W/client_key.pub" "$W/b_authkeys"
cp "$W/op_key.pub" "$W/t_authkeys"
chmod 600 "$W/b_authkeys" "$W/t_authkeys"

OP_FP=$($SSHKEYGEN -lf "$W/op_key.pub" | awk '{print $2}')
verbose "operator key fingerprint: $OP_FP"

# known_hosts for the inner hops (HostKeyAlias matches the client config).
{
	printf 'app-1 '; awk '{print $1" "$2}' "$W/host_app.pub"
	printf 'db-1 ';  awk '{print $1" "$2}' "$W/host_db.pub"
} > "$W/known_hosts"
chmod 600 "$W/known_hosts"

# Alert hook: records the policy context supplied through environment.
cat > "$W/alert.sh" <<'ALERTEOF'
#!/bin/sh
W=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
{
	echo "ALERT reason=${AFP_REASON:-?} host=${AFP_TARGET_HOST:-} \
command=${AFP_COMMAND:-} peer=${AFP_PEER_COMM:-} pid=${AFP_PEER_PID:-} \
uid=${AFP_PEER_UID:-} key=${AFP_KEY_FINGERPRINT:-} user=${AFP_USER:-} mode=${AFP_POLICY_MODE:-}"
} >> "$W/alerts.log"
touch "$W/alert.fired"
ALERTEOF
chmod 755 "$W/alert.sh"

# Inner-hop client configuration (our patched ssh sends the context ext).
cat > "$W/ssh_client_config" <<EOF
Host app-1
	HostName 127.0.0.1
	Port $P_APP
	User $USER_NAME
	HostKeyAlias app-1
	UserKnownHostsFile $W/known_hosts
	GlobalKnownHostsFile /dev/null
	StrictHostKeyChecking yes
	PubkeyAuthentication yes
	PasswordAuthentication no
	KbdInteractiveAuthentication no
	BatchMode yes

Host db-1
	HostName 127.0.0.1
	Port $P_DB
	User $USER_NAME
	HostKeyAlias db-1
	UserKnownHostsFile $W/known_hosts
	GlobalKnownHostsFile /dev/null
	StrictHostKeyChecking yes
	PubkeyAuthentication yes
	PasswordAuthentication no
	KbdInteractiveAuthentication no
	BatchMode yes
EOF

# Driver executed inside the bastion session; SSH_AUTH_SOCK is the
# policy-filtered forwarded agent socket.
cat > "$W/driver.sh" <<'DRIVEREOF'
#!/bin/sh
W=$1
B=$2
SYSSSH=$3
export HOME="$W/fakehome"
mkdir -p "$HOME/.ssh"
SSH_INNER="$B/ssh -F $W/ssh_client_config -o ConnectTimeout=20 -o LogLevel=ERROR"

run_case() {
	name=$1; shift
	"$@" >"$W/$name.out" 2>"$W/$name.err"
	echo $? >"$W/$name.rc"
}

# Scenario 1: authorised target + authorised command.
run_case s1_allow      $SSH_INNER app-1 uptime
# Scenario 2: target host outside AgentForwardAllowHosts.
run_case s2_hostdeny   $SSH_INNER db-1 true
# Scenario 3: authorised host but command outside AgentForwardAllowCommands.
run_case s3_cmddeny    $SSH_INNER app-1 'reboot --force'
# Scenario 4: non-ssh client speaking the agent protocol directly.
"$W/rawclient" "$SSH_AUTH_SOCK" "$W/op_key.pub" \
	>"$W/s4_raw.out" 2>"$W/s4_raw.err"
echo $? >"$W/s4_raw.rc"

# Scenarios 5/6: an unmodified system ssh client sends no policy context
# extension, so the sshd filter derives host/command from the peer
# process argv (/proc/<pid>/cmdline).
if [ -x "$SYSSSH" ]; then
	$SYSSSH -F "$W/ssh_client_config" -o ConnectTimeout=20 \
	    -o LogLevel=ERROR app-1 uptime >"$W/s5_peer_allow.out" \
	    2>"$W/s5_peer_allow.err"
	echo $? >"$W/s5_peer_allow.rc"
	$SYSSSH -F "$W/ssh_client_config" -o ConnectTimeout=20 \
	    -o LogLevel=ERROR db-1 true >"$W/s6_peer_deny.out" \
	    2>"$W/s6_peer_deny.err"
	echo $? >"$W/s6_peer_deny.rc"
else
	echo skip >"$W/s5_peer_allow.rc"
	echo skip >"$W/s6_peer_deny.rc"
fi

echo DRIVER_DONE
DRIVEREOF
chmod 755 "$W/driver.sh"

# ------------------------------------------------------------------
# sshd configurations
# ------------------------------------------------------------------
common_sshd_config() {
	cfg=$1; port=$2; hostkey=$3; authkeys=$4
	cat > "$cfg" <<EOF
	StrictModes		no
	AddressFamily		inet
	ListenAddress		127.0.0.1
	Port			$port
	PidFile			$W/$(basename "$cfg" .conf).pid
	HostKey			$hostkey
	AuthorizedKeysFile	$authkeys
	LogLevel		DEBUG3
	PerSourcePenalties	no
	PasswordAuthentication	no
	KbdInteractiveAuthentication no
	PubkeyAuthentication	yes
	SshdSessionPath		$SSHD_SESSION
	SshdAuthPath		$SSHD_AUTH
EOF
}

common_sshd_config "$W/bastion.conf" "$P_B" "$W/host_b" "$W/b_authkeys"
cat >> "$W/bastion.conf" <<EOF
	AllowAgentForwarding	yes
	AgentForwardPolicy	enforce
	AgentForwardAllowHosts	app-1
	AgentForwardAllowHosts	app-2
	AgentForwardAllowCommands	uptime
	AgentForwardAllowCommands	whoami
	AgentForwardAllowCommands	"df -h"
	AgentForwardAuditLog	$W/audit.jsonl
	AgentForwardAlertCommand	$W/alert.sh
EOF

common_sshd_config "$W/app.conf" "$P_APP" "$W/host_app" "$W/t_authkeys"
common_sshd_config "$W/db.conf"  "$P_DB"  "$W/host_db"  "$W/t_authkeys"

# Match-block compatibility check: Match overrides only the listed keys.
cat > "$W/match.conf" <<EOF
	StrictModes		no
	ListenAddress		127.0.0.1
	Port			$P_BASE
	HostKey			$W/host_b
	PidFile			$W/match.pid
	SshdSessionPath		$SSHD_SESSION
	SshdAuthPath		$SSHD_AUTH
	AgentForwardPolicy	enforce
	AgentForwardAllowHosts	global-*
	Match User $USER_NAME
		AgentForwardPolicy	audit
		AgentForwardAllowHosts	match-*
EOF

for cfg in bastion app db match; do
	$SSHD -t -f "$W/$cfg.conf" || fatal "sshd config check failed: $cfg"
done

if $SSHD -T -f "$W/match.conf" -C "user=$USER_NAME,host=localhost,addr=127.0.0.1" \
    2>/dev/null | grep -q '^AgentForwardPolicy audit$' && \
   $SSHD -T -f "$W/match.conf" -C "user=$USER_NAME,host=localhost,addr=127.0.0.1" \
    2>/dev/null | grep -q '^AgentForwardAllowHosts match-\*$' && \
   ! $SSHD -T -f "$W/match.conf" -C "user=$USER_NAME,host=localhost,addr=127.0.0.1" \
    2>/dev/null | grep -q 'global-\*'; then
	verbose "ok: Match block overrides AgentForward* settings"
else
	fail "Match block handling for AgentForward* broken"
fi
if $SSHD -T -f "$W/match.conf" 2>/dev/null | grep -q '^AgentForwardPolicy enforce$' && \
   $SSHD -T -f "$W/match.conf" 2>/dev/null | grep -q '^AgentForwardAllowHosts global-\*$'; then
	verbose "ok: global AgentForward* settings dump"
else
	fail "global AgentForward* dump broken"
fi

# ------------------------------------------------------------------
# Start the laptop agent with the operator key.
# ------------------------------------------------------------------
"$SSHAGENT" -d -a "$W/agent.sock" >"$W/agent.log" 2>&1 &
AGENT_PID=$!
i=0
while [ ! -S "$W/agent.sock" ] && [ $i -lt 50 ]; do
	sleep 0.1; i=$((i + 1))
done
[ -S "$W/agent.sock" ] || fatal "ssh-agent did not start (see $W/agent.log)"
SSH_AUTH_SOCK="$W/agent.sock" "$SSHADD" "$W/op_key" >/dev/null 2>&1 || \
	fatal "ssh-add operator key failed"
verbose "operator key loaded into laptop agent"

# ------------------------------------------------------------------
# Start the three sshd instances.
# ------------------------------------------------------------------
start_sshd() {
	cfg=$1
	name=$(basename "$cfg" .conf)
	$SSHD -f "$cfg" -E"$W/$name.sshd.log" || fatal "start $name sshd failed"
	i=0
	while [ ! -f "$W/$name.pid" ] && [ $i -lt 50 ]; do
		sleep 0.1; i=$((i + 1))
	done
	[ -f "$W/$name.pid" ] || fatal "$name sshd did not write pid (see $W/$name.sshd.log)"
	kill -0 "$(cat "$W/$name.pid")" 2>/dev/null || \
		fatal "$name sshd not running (see $W/$name.sshd.log)"
	verbose "$name sshd up on port $(grep -E '^	Port' "$cfg" | awk '{print $2}')"
}
start_sshd "$W/app.conf"
start_sshd "$W/db.conf"
start_sshd "$W/bastion.conf"

# Give the listeners a moment to accept.
sleep 1

# ------------------------------------------------------------------
# Outer hop: ssh -A to the bastion; the driver runs the four cases.
# ------------------------------------------------------------------
SSH_AUTH_SOCK="$W/agent.sock" "$SSH" -A \
	-i "$W/client_key" \
	-o StrictHostKeyChecking=no \
	-o UserKnownHostsFile=/dev/null \
	-o GlobalKnownHostsFile=/dev/null \
	-o BatchMode=yes \
	-o ConnectTimeout=20 \
	-o LogLevel=INFO \
	-p "$P_B" "$USER_NAME@127.0.0.1" \
	"sh $W/driver.sh $W $B $SYS_SSH" >"$W/outer.out" 2>"$W/outer.err"
OUTER_RC=$?
verbose "outer ssh -A exit=$OUTER_RC"
[ "$OUTER_RC" -eq 0 ] || {
	fail "outer ssh -A to bastion failed (rc=$OUTER_RC); see $W/outer.err and $W/bastion.sshd.log"
	cat "$W/outer.err" | sed 's/^/  outer-stderr: /'
}

# Wait for asynchronous alert children to finish writing.
i=0
while [ ! -s "$W/alerts.log" ] && [ $i -lt 100 ]; do
	sleep 0.1; i=$((i + 1))
done
sleep 0.5

# ------------------------------------------------------------------
# Assertions: scenario results.
# ------------------------------------------------------------------
check_rc() {
	name=$1; expected=$2; rcfile=$3
	actual=$(cat "$rcfile" 2>/dev/null || echo "missing")
	if [ "$actual" = "$expected" ]; then
		verbose "ok: $name rc=$actual"
	else
		fail "$name: expected rc=$expected got rc=$actual"
	fi
}

check_nonzero() {
	name=$1; rcfile=$2
	actual=$(cat "$rcfile" 2>/dev/null || echo "missing")
	if [ "$actual" != "0" ] && [ "$actual" != "missing" ]; then
		verbose "ok: $name failed as expected (rc=$actual)"
	else
		fail "$name: expected non-zero exit, got rc=$actual"
	fi
}

check_rc "scenario1 authorised host+command" 0 "$W/s1_allow.rc"
check_nonzero "scenario2 unauthorised target host" "$W/s2_hostdeny.rc"
check_nonzero "scenario3 unauthorised command" "$W/s3_cmddeny.rc"
check_nonzero "scenario4 raw agent client denied" "$W/s4_raw.rc"

if [ -x "$SYS_SSH" ]; then
	check_rc "scenario5 stock ssh peer-context allowed" 0 "$W/s5_peer_allow.rc"
	check_nonzero "scenario6 stock ssh peer-context host denied" "$W/s6_peer_deny.rc"
	grep -q 'Permission denied' "$W/s6_peer_deny.err" 2>/dev/null || \
		fail "scenario6: expected Permission denied in $W/s6_peer_deny.err"
else
	verbose "skip scenarios 5/6: no system ssh at $SYS_SSH"
fi

# The denied inner ssh sessions must fail publickey authentication.
grep -q 'Permission denied' "$W/s2_hostdeny.err" 2>/dev/null || \
	fail "scenario2: expected Permission denied in $W/s2_hostdeny.err: $(cat "$W/s2_hostdeny.err" 2>/dev/null)"
grep -q 'Permission denied' "$W/s3_cmddeny.err" 2>/dev/null || \
	fail "scenario3: expected Permission denied in $W/s3_cmddeny.err: $(cat "$W/s3_cmddeny.err" 2>/dev/null)"
grep -q 'SIGN_DENIED' "$W/s4_raw.out" 2>/dev/null || \
	fail "scenario4: raw client expected SIGN_DENIED, got: $(cat "$W/s4_raw.out" "$W/s4_raw.err" 2>/dev/null)"

# Authorised hop must actually have executed uptime on the app host.
if [ -s "$W/s1_allow.out" ]; then
	verbose "scenario1 output: $(head -c 120 "$W/s1_allow.out" | tr '\n' ' ')"
else
	fail "scenario1: authorised command produced no output"
fi

# ------------------------------------------------------------------
# Audit trail (JSONL) assertions.
# ------------------------------------------------------------------
AUDIT="$W/audit.jsonl"
if [ ! -s "$AUDIT" ]; then
	fail "audit log missing or empty: $AUDIT"
else
	verbose "audit records: $(wc -l < "$AUDIT")"

	grep -q "\"event\":\"agent_key_sign\".*\"decision\":\"allow\".*\"target_host\":\"app-1\".*\"command\":\"uptime\"" "$AUDIT" || \
		fail "audit: missing ALLOW sign record for app-1/uptime"

	grep -q "\"event\":\"agent_key_sign\".*\"decision\":\"deny\".*\"reason\":\"host-not-allowed\".*\"target_host\":\"db-1\"" "$AUDIT" || \
		fail "audit: missing DENY host-not-allowed record for db-1"

	grep -q "\"event\":\"agent_key_sign\".*\"decision\":\"deny\".*\"reason\":\"command-not-allowed\".*\"target_host\":\"app-1\".*\"command\":\"reboot --force\"" "$AUDIT" || \
		fail "audit: missing DENY command-not-allowed record for reboot"

	grep -q "\"event\":\"agent_key_sign\".*\"decision\":\"deny\".*\"reason\":\"no-context\".*\"peer_comm\":\"rawclient\"" "$AUDIT" || \
		fail "audit: missing DENY no-context record for rawclient"

	if [ -x "$SYS_SSH" ]; then
		grep -q "\"event\":\"agent_key_sign\".*\"decision\":\"allow\".*\"context_source\":\"peer-process\".*\"target_host\":\"app-1\".*\"command\":\"uptime\"" "$AUDIT" || \
			fail "audit: missing ALLOW peer-process record for stock ssh app-1/uptime"
		grep -q "\"event\":\"agent_key_sign\".*\"decision\":\"deny\".*\"reason\":\"host-not-allowed\".*\"context_source\":\"peer-process\".*\"target_host\":\"db-1\"" "$AUDIT" || \
			fail "audit: missing DENY peer-process host-not-allowed record for stock ssh db-1"
	fi

	grep -q "\"key_fingerprint\":\"$OP_FP\"" "$AUDIT" || \
		fail "audit: operator key fingerprint $OP_FP not recorded"

	ctx_deny=$(grep -c '"event":"agent_forward_context".*"decision":"deny"' "$AUDIT" 2>/dev/null || echo 0)
	if [ "$ctx_deny" -ge 2 ]; then
		verbose "ok: $ctx_deny context-denial records"
	else
		fail "audit: expected >=2 context denial records, got $ctx_deny"
	fi

	# Every recorded decision must be valid JSON (python3 when present).
	if command -v python3 >/dev/null 2>&1; then
		if python3 - "$AUDIT" <<'PYEOF'
import json, sys
n = 0
with open(sys.argv[1]) as f:
    for line in f:
        line = line.strip()
        if line:
            json.loads(line); n += 1
print(f"valid JSONL records: {n}")
PYEOF
		then
			verbose "ok: audit log is valid JSONL"
		else
			fail "audit log contains non-JSON lines"
		fi
	fi
fi

# ------------------------------------------------------------------
# Alerting assertions.
# ------------------------------------------------------------------
if [ -s "$W/alerts.log" ]; then
	verbose "alert records: $(wc -l < "$W/alerts.log")"
	grep -q 'reason=host-not-allowed' "$W/alerts.log" || fail "alert: missing host-not-allowed alert"
	grep -q 'reason=command-not-allowed' "$W/alerts.log" || fail "alert: missing command-not-allowed alert"
	grep -q 'reason=no-context' "$W/alerts.log" || fail "alert: missing no-context alert"
else
	fail "alert command produced no records ($W/alerts.log)"
fi
[ -f "$W/alert.fired" ] || fail "alert marker $W/alert.fired absent"

# ------------------------------------------------------------------
# Summary / exit.
# ------------------------------------------------------------------
verbose "---- audit events ----"
if [ -s "$AUDIT" ]; then
	awk '{
		if (match($0, /"event":"[^"]+"/)) e=substr($0, RSTART+9, RLENGTH-10);
		if (match($0, /"decision":"[^"]+"/)) d=substr($0, RSTART+12, RLENGTH-13);
		if (match($0, /"reason":"[^"]+"/)) r=substr($0, RSTART+10, RLENGTH-11);
		if (match($0, /"target_host":"[^"]*"/)) h=substr($0, RSTART+14, RLENGTH-15);
		if (match($0, /"command":"[^"]*"/)) c=substr($0, RSTART+11, RLENGTH-12);
		printf "  %-22s %-5s %-24s host=%-8s cmd=%s\n", e, d, r, h, c
	}' "$AUDIT"
fi
verbose "---- alerts ----"
[ -s "$W/alerts.log" ] && sed 's/^/  /' "$W/alerts.log"

if [ "$STANDALONE" = "1" ]; then
	if [ "$RESULT" -eq 0 ]; then
		echo "PASS $tid (workdir=$W)"
		trap - EXIT
		afp_cleanup
		exit 0
	fi
	echo "FAIL $tid (workdir=$W; logs: $W/*.log)"
	trap - EXIT
	afp_cleanup
	exit 1
fi

# Under regress/test-exec.sh: leave RESULT for the harness and let its
# cleanup run; our EXIT trap stops the sshd/agent we started.
if [ "$RESULT" -ne 0 ]; then
	echo "FAIL $tid (workdir=$W)"
fi
