#!/bin/bash
# Unit tests that need no root and no network namespaces.
# Covers: English-only output, multi-tunnel name / /30 suggestions, subnet collision.
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
SCRIPT="$HERE/../gretun.sh"
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
PASS=0; FAIL=0
t() { local d=$1; shift; if "$@"; then echo "PASS: $d"; PASS=$((PASS+1)); else echo "FAIL: $d"; FAIL=$((FAIL+1)); fi; }

echo "== English-only script"
t "no Persian/Arabic characters in gretun.sh" test "$(grep -cP '[\x{0600}-\x{06FF}\x{200C}]' "$SCRIPT")" = 0
t "no non-ASCII characters (emoji etc.) in gretun.sh" test "$(grep -cP '[^\x00-\x7F]' "$SCRIPT")" = 0

# lib <conf_dir> <bash code>: source the script with a private config dir
lib() { GRETUN_SOURCED=1 GRETUN_CONF_DIR="$1" bash -c "source '$SCRIPT'; $2"; }
mkconf() { # mkconf dir name local_gre remote_gre
  printf 'NAME="%s"\nROLE="1"\nLOCAL_PUBLIC_IP="1.1.1.1"\nLOCAL_AUTO="0"\nREMOTE_PUBLIC_IP="2.2.2.2"\nLOCAL_GRE_IP="%s/30"\nREMOTE_GRE_IP="%s"\nMTU="1390"\nTTL="255"\nWATCHDOG="1"\n' "$2" "$3" "$4" >"$1/$2.conf"
}

echo "== suggestions"
D="$T/c"; mkdir -p "$D"
t "empty dir suggests gre1" test "$(lib "$D" next_free_name)" = gre1
t "empty dir suggests 10.10.10.1/10.10.10.2" test "$(lib "$D" 'next_free_pair x')" = "10.10.10.1 10.10.10.2"
mkconf "$D" gre1 10.10.10.1 10.10.10.2
t "one tunnel -> suggests gre2" test "$(lib "$D" next_free_name)" = gre2
t "one tunnel -> suggests 10.10.10.5/10.10.10.6" test "$(lib "$D" 'next_free_pair gre2')" = "10.10.10.5 10.10.10.6"
mkconf "$D" gre2 10.10.10.6 10.10.10.5
t "two tunnels -> suggests gre3" test "$(lib "$D" next_free_name)" = gre3
t "two tunnels -> suggests 10.10.10.9/10.10.10.10" test "$(lib "$D" 'next_free_pair gre3')" = "10.10.10.9 10.10.10.10"
t "overwriting gre1 frees its own block" test "$(lib "$D" 'next_free_pair gre1')" = "10.10.10.1 10.10.10.2"

echo "== collisions"
t "10.10.10.2 collides for a new tunnel" lib "$D" 'subnet_used_by_other gre3 10.10.10.2'
t "10.10.10.5 collides for a new tunnel" lib "$D" 'subnet_used_by_other gre3 10.10.10.5'
t "10.10.10.9 is free" lib "$D" '! subnet_used_by_other gre3 10.10.10.9'
t "same tunnel name may reuse its own block" lib "$D" '! subnet_used_by_other gre1 10.10.10.1'

# interactive flow with root / deps / route detection stubbed out
inter() { # inter <stdin>
  printf '%b' "$1" | GRETUN_SOURCED=1 GRETUN_CONF_DIR="$D" GRETUN_NO_SYSTEMD=1 bash -c "source '$SCRIPT'
    ensure_root() { :; }; install_deps() { :; }; detect_src() { echo 3.3.3.3; }
    ROLE='' NAME='' LOCAL_PUBLIC_IP='' REMOTE_PUBLIC_IP='' TUN_LOCAL='' TUN_REMOTE='' MTU='' WATCHDOG=''
    setup_tunnel" 2>&1
}
echo "== interactive configure"
# role 1, accept every default, remote 4.4.4.4, then answer n at Continue
out=$(inter '1\n\n\n4.4.4.4\n\n\n\ny\nn\n')
t "interactive default name is gre3" grep -q 'Interface *: gre3' <<<"$out"
t "interactive default /30 is 10.10.10.9" grep -q 'Tunnel IP (here) *: 10.10.10.9/30' <<<"$out"
t "nothing written when cancelled" test ! -e "$D/gre3.conf"
out=$(inter '1\n\n\n4.4.4.4\n10.10.10.1\n10.10.10.2\n')
t "interactive rejects a colliding /30" grep -q 'already used by another tunnel' <<<"$out"
t "rejected tunnel not written" test ! -e "$D/gre3.conf"
t "interactive output is plain ASCII" bash -c '! grep -qP "[^\x00-\x7F]" <<<"$1"' _ "$out"

echo "== health probe fallbacks"
probe() { GRETUN_SOURCED=1 GRETUN_STATE_DIR="$T/run" bash -c "source '$SCRIPT'; mkdir -p \$STATE_DIR; $1"; }
t "ICMP ok -> method icmp" probe 'ping() { return 0; }; tunnel_probe 10.9.9.9 && [ "$PROBE_METHOD" = icmp ]'
python3 -c "import socket,time
s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); s.bind(('127.0.0.1',47999)); s.listen(5); time.sleep(8)" &
LPID=$!; sleep 1
t "ICMP blocked, TCP PROBE_PORT open -> tcp:47999" probe 'ping() { return 1; }; tunnel_probe 127.0.0.1 47999 && [ "$PROBE_METHOD" = tcp:47999 ]'
kill $LPID 2>/dev/null
t "ICMP and TCP fail -> probe fails" probe 'ping() { return 1; }; timeout() { return 1; }; ! tunnel_probe 10.9.9.9'
t "RX baseline then increase -> active" probe 'c=100; rx_packets() { echo $c; }; ! rx_active x && c=150 && rx_active x'
t "RX unchanged -> not active" probe 'rx_packets() { echo 7; }; rx_active y; ! rx_active y'
t "probe functions shipped in gretun-ctl" bash -c "grep -q 'tunnel_probe rx_packets rx_active' '$SCRIPT'"

echo
echo "RESULT: $PASS passed, $FAIL failed"
[ $FAIL -eq 0 ]
