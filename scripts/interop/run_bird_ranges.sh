#!/usr/bin/env bash
# Dynamic peer interop: BIRD sessions dial into focld's [[peer_ranges]].
#
# One BIRD runs several BGP sessions, each from its own loopback address, the
# way a network's nodes would connect from addresses in one prefix:
#   1. dual-stack: focld on [::] with an IPv4 range (max_peers = 2, three BIRD
#      sessions) and an IPv6 range (one BIRD session from ::1). Checks the cap,
#      routes both ways, and that a session BIRD drops frees its slot.
#   2. md5: an IPv4 range with a TCP-MD5 prefix key; a session with the wrong
#      password stays out.
#   3. tcp-ao: the same with TCP-AO keys (skipped on a kernel without TCP-AO).
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
RUNTIME_DIR="$ROOT_DIR/scripts/interop/.runtime"
mkdir -p "$RUNTIME_DIR"

BIRD_BIN="${BIRD_BIN:-$(command -v bird || true)}"
BIRDC_BIN="${BIRDC_BIN:-$(command -v birdc || true)}"
FOCL_PORT="${FOCL_PORT:-2179}"
BIRD_PORT="${BIRD_PORT:-3179}"
SECRET="focl-bird-ranges"
# focld is 127.0.0.1 (and ::1); the BIRD sessions come from 127.0.0.2-4 and
# ::1. BIRD rejects a NEXT_HOP equal to its own address, so focld only
# announces an IPv4 route, with next hop 127.0.0.1.
FOCL_ADDR="127.0.0.1"

if [[ "$OSTYPE" != "linux-gnu"* ]]; then
	echo "binding sessions to 127.0.0.2-4 needs Linux; skipping on $OSTYPE" >&2
	exit 0
fi
if [[ ! -x "$BIRD_BIN" || ! -x "$BIRDC_BIN" ]]; then
	echo "bird/birdc not found; set BIRD_BIN and BIRDC_BIN (BIRD 2.17+ or 3.1+)" >&2
	exit 1
fi
if ! command -v jq >/dev/null; then
	echo "jq not found; it reads focl's JSON output" >&2
	exit 1
fi

cargo build --bin focld --bin focl
FOCLD_BIN="$ROOT_DIR/target/debug/focld"
FOCL_BIN="$ROOT_DIR/target/debug/focl"

FOCL_SOCKET="$RUNTIME_DIR/focld-ranges.sock"
BIRD_SOCKET="$RUNTIME_DIR/bird-ranges.ctl"

stop_daemons() {
	set +e
	if [[ -n "${FOCLD_PID:-}" ]]; then
		kill "$FOCLD_PID" 2>/dev/null
		wait "$FOCLD_PID" 2>/dev/null
		FOCLD_PID=""
	fi
	if [[ -n "${BIRD_PID:-}" ]]; then
		kill "$BIRD_PID" 2>/dev/null
		wait "$BIRD_PID" 2>/dev/null
		BIRD_PID=""
	fi
	rm -f "$FOCL_SOCKET" "$BIRD_SOCKET"
	set -e
}
trap stop_daemons EXIT

focl() {
	"$FOCL_BIN" --socket "$FOCL_SOCKET" "$@"
}

birdc() {
	"$BIRDC_BIN" -s "$BIRD_SOCKET" "$@"
}

# One line per peer focld knows: address, range ("-" for a configured peer),
# state, auth mode.
focl_peers() {
	focl peer list | jq -r '.result.peers[] | "\(.address) \(.range // "-") \(.state) \(.auth_mode)"'
}

# established_in <range>: the addresses of the range's established peers.
established_in() {
	focl_peers | awk -v range="$1" '$2 == range && $3 == "established" { print $1 }'
}

# range_has_established <range> <count>
range_has_established() {
	[[ $(established_in "$1" | wc -l) -eq $2 ]]
}

# peer_has <address> <state> <auth mode>
peer_has() {
	focl_peers | awk -v address="$1" -v state="$2" -v auth="$3" \
		'$1 == address && $3 == state && $4 == auth { found = 1 } END { exit !found }'
}

peer_listed() {
	focl_peers | awk -v address="$1" '$1 == address { found = 1 } END { exit !found }'
}

peer_gone() {
	! peer_listed "$1"
}

# focl_learned <address> <prefix>
focl_learned() {
	local rib
	rib="$(focl rib in "$1")"
	jq -e --arg prefix "$2" '.result.prefixes | index($prefix)' <<<"$rib" >/dev/null
}

# bird_learned <protocol> <prefix>. Output is captured before grepping: with
# pipefail, `cmd | grep -q` fails when grep exits early and the writer gets
# SIGPIPE.
bird_learned() {
	local routes
	routes="$(birdc show route protocol "$1")"
	grep -q "$2" <<<"$routes"
}

wait_for() {
	local description="$1"
	shift
	for ((i = 1; i <= 40; i++)); do
		if "$@" >/dev/null 2>&1; then
			return 0
		fi
		sleep 1
	done
	echo "timed out waiting for: $description" >&2
	return 1
}

# stays_out <address> <seconds>: the address never shows up in focld's peer
# list while BIRD keeps retrying it.
stays_out() {
	for ((i = 1; i <= $2 * 2; i++)); do
		if peer_listed "$1"; then
			echo "$1 got a session it should not have" >&2
			return 1
		fi
		sleep 0.5
	done
}

# tcp_ext_counter <name>: a TcpExt counter from /proc/net/netstat, such as
# TCPMD5Failure or TCPAOBad.
tcp_ext_counter() {
	awk -v name="$1" '$1 == "TcpExt:" {
		if (!header) { for (i = 2; i <= NF; i++) column[$i] = i; header = 1 }
		else if (name in column) { print $column[name]; exit }
	}' /proc/net/netstat
}

fail() {
	echo "FAILED: $1" >&2
	echo "--- focl peer list ---" >&2
	focl_peers >&2 || true
	echo "--- birdc show protocols ---" >&2
	birdc show protocols >&2 || true
	echo "--- $BIRD_LOG ---" >&2
	tail -n 60 "$BIRD_LOG" >&2 || true
	echo "--- $FOCLD_LOG ---" >&2
	tail -n 60 "$FOCLD_LOG" >&2 || true
	exit 1
}

# bird_node <protocol nodeN> <local address> <neighbor address> <channel>
#           [auth lines] [channel lines]
#
# nodeN listens on BIRD_PORT + N. BIRD shares a listening socket between the
# sessions on one port, and the nodes' TCP-AO keys, all for focld's address
# with the same KeyIDs, cannot share one (RFC 5925 s3.1).
bird_node() {
	cat <<EOF
protocol bgp $1 {
	local $2 port $((BIRD_PORT + ${1#node})) as 65002;
	neighbor $3 port $FOCL_PORT as 65001;
	multihop;
	# Retry within seconds, not BIRD's default minutes, after focld refuses.
	connect delay time 1;
	connect retry time 2;
	error wait time 1, 3;
	$4 {
		import all;
		export all;
		${6:-}
	};
	${5:-}
}
EOF
}

# The BIRD side of every scenario: a static route per family and the nodes.
# The nodes share one router id; focld does not compare peers' ids.
bird_config() {
	cat <<EOF
log stderr all;
router id 127.0.0.2;

# No "protocol device": multihop sessions over loopback don't need it, and it
# needs netlink, which sandboxes often block.
protocol static {
	ipv4;
	route 198.51.100.0/24 blackhole;
}

protocol static {
	ipv6;
	route 2001:db8:b1d::/48 blackhole;
}

EOF
	cat
}

# focl_config <listen address> <ranges>
focl_config() {
	cat <<EOF
[global]
asn = 65001
router_id = "$FOCL_ADDR"
listen = true
listen_addr = "$1"
control_socket = "$FOCL_SOCKET"
log_level = "debug"

$2

[[prefixes]]
network = "203.0.113.0/24"
next_hop = "$FOCL_ADDR"

[archive]
enabled = false
EOF
}

# start <name> <focl config> <bird config>. Returns 2 when focld refuses to
# start because the kernel has no TCP-AO.
start() {
	BIRD_LOG="$RUNTIME_DIR/bird-ranges-$1.log"
	FOCLD_LOG="$RUNTIME_DIR/focld-ranges-$1.log"
	local focl_cfg="$RUNTIME_DIR/focl-ranges-$1.toml"
	local bird_cfg="$RUNTIME_DIR/bird-ranges-$1.conf"
	echo "$2" >"$focl_cfg"
	echo "$3" >"$bird_cfg"

	echo "[$1] starting focld and BIRD..."
	"$FOCLD_BIN" --config "$focl_cfg" >"$FOCLD_LOG" 2>&1 &
	FOCLD_PID=$!
	for _ in $(seq 1 20); do
		if focl peer list >/dev/null 2>&1; then
			break
		fi
		if ! kill -0 "$FOCLD_PID" 2>/dev/null; then
			wait "$FOCLD_PID" 2>/dev/null || true
			FOCLD_PID=""
			if grep -q "this kernel has no TCP-AO" "$FOCLD_LOG"; then
				return 2
			fi
			fail "focld exited at startup"
		fi
		sleep 0.5
	done
	"$BIRD_BIN" -f -c "$bird_cfg" -s "$BIRD_SOCKET" >"$BIRD_LOG" 2>&1 &
	BIRD_PID=$!
}

scenario_dual_stack() {
	local ranges bird
	ranges=$(
		cat <<EOF
[[peer_ranges]]
name = "bird-v4"
prefix = "127.0.0.0/24"
remote_as = 65002
max_peers = 2

[[peer_ranges]]
name = "bird-v6"
prefix = "::/64"
remote_as = 65002
EOF
	)
	bird=$(
		{
			bird_node node2 127.0.0.2 "$FOCL_ADDR" ipv4
			bird_node node3 127.0.0.3 "$FOCL_ADDR" ipv4
			bird_node node4 127.0.0.4 "$FOCL_ADDR" ipv4
			# Over ::1 to ::1 BIRD's own next hop would equal its neighbor's
			# address, a NEXT_HOP it refuses to send.
			bird_node node6 ::1 ::1 ipv6 "" "next hop address 2001:db8::b1d;"
		} | bird_config
	)
	start dual-stack "$(focl_config "[::]:$FOCL_PORT" "$ranges")" "$bird"

	wait_for "two bird-v4 peers established" range_has_established bird-v4 2 ||
		fail "the IPv4 range did not fill up"
	wait_for "::1 established in bird-v6" peer_has ::1 established none ||
		fail "the IPv6 range took no peer"
	[[ $(established_in bird-v6) == "::1" ]] || fail "::1 is not listed in bird-v6"

	local admitted refused=""
	mapfile -t admitted < <(established_in bird-v4)
	for address in 127.0.0.2 127.0.0.3 127.0.0.4; do
		if [[ " ${admitted[*]} " != *" $address "* ]]; then
			refused=$address
		fi
	done
	echo "[dual-stack] bird-v4 took ${admitted[*]}; $refused is over max_peers"
	stays_out "$refused" 6 || fail "max_peers did not hold"

	for address in "${admitted[@]}"; do
		wait_for "focld learning 198.51.100.0/24 from $address" \
			focl_learned "$address" 198.51.100.0/24 ||
			fail "no route from $address"
		wait_for "BIRD node${address##*.} learning 203.0.113.0/24" \
			bird_learned "node${address##*.}" 203.0.113.0/24 ||
			fail "no route to $address"
	done
	wait_for "focld learning 2001:db8:b1d::/48 from ::1" \
		focl_learned ::1 2001:db8:b1d::/48 ||
		fail "no route from ::1"

	# A node that goes away frees its slot, and the waiting one takes it.
	local leaving=${admitted[0]}
	birdc disable "node${leaving##*.}" >/dev/null
	wait_for "focld forgetting $leaving" peer_gone "$leaving" ||
		fail "$leaving stayed after its session ended"
	wait_for "$refused established in its freed slot" peer_has "$refused" established none ||
		fail "$refused did not get the freed slot"
	range_has_established bird-v4 2 || fail "bird-v4 does not hold two peers"
	echo "[dual-stack] OK: max_peers held, routes both ways, $leaving left and $refused took its slot"
	stop_daemons
}

# scenario_auth <name> <focl auth> <bird auth> <bird wrong auth> <auth mode>
#               <kernel counter of segments that failed authentication>
scenario_auth() {
	local ranges bird
	ranges=$(
		cat <<EOF
[[peer_ranges]]
name = "bird-$1"
prefix = "127.0.0.0/24"
remote_as = 65002
$2
EOF
	)
	bird=$(
		{
			bird_node node2 127.0.0.2 "$FOCL_ADDR" ipv4 "$3"
			bird_node node3 127.0.0.3 "$FOCL_ADDR" ipv4 "$3"
			bird_node node4 127.0.0.4 "$FOCL_ADDR" ipv4 "$4"
		} | bird_config
	)
	local status=0 rejected_before
	rejected_before=$(tcp_ext_counter "$6")
	start "$1" "$(focl_config "$FOCL_ADDR:$FOCL_PORT" "$ranges")" "$bird" || status=$?
	if [[ $status -eq 2 ]]; then
		echo "[$1] SKIPPED: this kernel has no TCP-AO (needs Linux 6.7+ built with CONFIG_TCP_AO)"
		return
	fi

	for address in 127.0.0.2 127.0.0.3; do
		wait_for "$address established over $5" peer_has "$address" established "$5" ||
			fail "$address did not get an authenticated session"
		wait_for "focld learning 198.51.100.0/24 from $address" \
			focl_learned "$address" 198.51.100.0/24 ||
			fail "no route from $address"
		wait_for "BIRD node${address##*.} learning 203.0.113.0/24" \
			bird_learned "node${address##*.}" 203.0.113.0/24 ||
			fail "no route to $address"
	done
	stays_out 127.0.0.4 6 || fail "a wrongly keyed node got a session"
	# It stayed out because focld's kernel dropped its segments, not because
	# BIRD could not set up its key.
	if grep -qE "node4: .*(Cannot add|No usable|Socket error)" "$BIRD_LOG"; then
		fail "BIRD could not key node4, so its refusal proves nothing"
	fi
	(($(tcp_ext_counter "$6") > rejected_before)) ||
		fail "the kernel counted no $6: node4's segments never reached focld's listener"
	echo "[$1] OK: one $5 key covers the range, a wrong key stays out ($6 rose)"
	stop_daemons
}

scenario_dual_stack

scenario_auth md5 \
	"password = \"$SECRET\"" \
	"authentication md5; password \"$SECRET\";" \
	"authentication md5; password \"not-the-secret\";" \
	md5 TCPMD5Failure

ao_keys() {
	echo "authentication ao; keys { key { send id 2; recv id 1; secret \"$1\"; algorithm hmac sha1; }; };"
}
scenario_auth tcp-ao \
	"$(
		cat <<EOF

[[peer_ranges.tcp_ao_keys]]
send_id = 1
recv_id = 2
algorithm = "hmac-sha1-96"
secret = "$SECRET"
EOF
	)" \
	"$(ao_keys "$SECRET")" \
	"$(ao_keys not-the-secret)" \
	tcp_ao TCPAOBad

echo "Interop OK: BIRD sessions from inside focld's peer ranges, IPv4 and IPv6, unauthenticated, TCP-MD5 and TCP-AO"
