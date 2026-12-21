#!/bin/bash
# Test-suite: emulates two servers with network namespaces. Run as root.
# NOTE: needs no ip_gre; "ip tunnel" is emulated by test/shim/ip over a veth "wire".
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
SCRIPT="$HERE/../gretun.sh"
SHIM="$HERE/shim"; chmod +x "$SHIM/ip"
T=$(mktemp -d)
PASS=0; FAIL=0
t() { local d=$1; shift; if "$@"; then echo "PASS: $d"; PASS=$((PASS+1)); else echo "FAIL: $d"; FAIL=$((FAIL+1)); fi; }
cleanup() { ip netns del gtA 2>/dev/null; ip netns del gtB 2>/dev/null; rm -rf "$T"; }
trap cleanup EXIT
ip netns del gtA 2>/dev/null; ip netns del gtB 2>/dev/null
ip netns add gtA; ip netns add gtB
ip link add u0 netns gtA type veth peer name u0 netns gtB
ip link add gre1 netns gtA type veth peer name gre1 netns gtB
for ns in gtA gtB; do
  ip -n $ns link set lo up
  ip -n $ns link set u0 up
  ip -n $ns link set gre1 up
done
ip -n gtA addr add 10.200.0.1/24 dev u0
ip -n gtB addr add 10.200.0.2/24 dev u0
mkdir -p "$T/A" "$T/B"
# run <A|B> cmd...  : executes inside the namespace with its own config dirs and the shim
run() {
  local s=$1; shift
  local ns=gt$s
  ip netns exec $ns env PATH="$SHIM:$PATH" SHIM_STATE="$T/$s" SHIM_WIRES="gre1" GRETUN_NO_SYSTEMD=1 \
    GRETUN_CONF_DIR="$T/$s/etc" GRETUN_SBIN_DIR="$T/$s/sbin" GRETUN_STATE_DIR="$T/$s/run" \
    GRETUN_SYSCTL_FILE="$T/$s/sysctl.conf" GRETUN_MODULES_FILE="$T/$s/modules.conf" "$@"
}
ctl() { local s=$1; shift; run "$s" "$T/$s/sbin/gretun-ctl" "$@"; }
pingA() { ip netns exec gtA ping -n -c 2 -W 1 "$1" >/dev/null 2>&1; }
pingB() { ip netns exec gtB ping -n -c 2 -W 1 "$1" >/dev/null 2>&1; }
seen() { ip netns exec "gt$1" env PATH="$SHIM:$PATH" SHIM_STATE="$T/$1" SHIM_WIRES="gre1" ip link show "$2" >/dev/null 2>&1; }
rules() { ip netns exec "gt$1" iptables -S | grep -Ec -- "-p (gre|47) "; }

echo "== 1. install both sides"
run A bash "$SCRIPT" install --role iran    --remote 10.200.0.2 --local 10.200.0.1 --yes >"$T/inA.log" 2>&1; echo "A install rc=$?"
run B bash "$SCRIPT" install --role foreign --remote 10.200.0.1 --local 10.200.0.2 --yes >"$T/inB.log" 2>&1; echo "B install rc=$?"
tail -n 12 "$T/inA.log"
t "A->B inner ping works after install" pingA 10.10.10.2
t "B->A inner ping works after install" pingB 10.10.10.1
t "A has exactly 2 GRE iptables rules" test "$(rules A)" = 2
t "config file mode 600" test "$(stat -c %a "$T/A/etc/gre1.conf")" = 600
t "sysctl file persisted" grep -q 'net.ipv4.ip_forward = 1' "$T/A/sysctl.conf"
t "modules file persisted" grep -q '^ip_gre$' "$T/A/modules.conf"
t "ip_forward is on" test "$(ip netns exec gtA cat /proc/sys/net/ipv4/ip_forward)" = 1
t "tunnel MTU is 1390" bash -c "ip netns exec gtA ip link show gre1 | grep -q 'mtu 1390'"

echo "== 2. simulated reboot of A (interface, rules and ip_forward gone)"
run A ip tunnel del gre1
ip netns exec gtA iptables -F
echo 0 | ip netns exec gtA tee /proc/sys/net/ipv4/ip_forward >/dev/null
t "tunnel is down after simulated reboot" bash -c "! ip netns exec gtA ping -n -c 1 -W 1 10.10.10.2 >/dev/null 2>&1"
t "no GRE rules after simulated reboot" test "$(rules A)" = 0
ctl A up gre1 >"$T/boot.log" 2>&1; echo "boot-service logic rc=$?"; cat "$T/boot.log"
t "tunnel back after boot service logic" pingA 10.10.10.2
t "B can reach A again" pingB 10.10.10.1
t "GRE rules restored (2)" test "$(rules A)" = 2
t "ip_forward restored" test "$(ip netns exec gtA cat /proc/sys/net/ipv4/ip_forward)" = 1
ctl A up gre1 >/dev/null 2>&1; ctl A up gre1 >/dev/null 2>&1
t "running boot logic 3x leaves no duplicate rules" test "$(rules A)" = 2
t "tunnel still works after repeated runs" pingA 10.10.10.2

echo "== 3. watchdog"
run A ip tunnel del gre1
t "tunnel really down" bash -c "! ip netns exec gtA ping -n -c 1 -W 1 10.10.10.2 >/dev/null 2>&1"
ctl A watch >"$T/w1.log" 2>&1; cat "$T/w1.log"
t "watchdog recreated the deleted tunnel" pingA 10.10.10.2
ctl A watch >"$T/w2.log" 2>&1
t "watchdog is quiet when healthy" test ! -s "$T/w2.log"
ip -n gtA addr flush dev gre1
ctl A watch >/dev/null 2>&1
t "watchdog repaired a flushed address" pingA 10.10.10.2
ip netns exec gtA iptables -F
ctl A watch >/dev/null 2>&1
t "watchdog restored flushed firewall rules" test "$(rules A)" = 2

echo "== 4. remote side silent (B wire down): rebuild only after 3 failed checks"
ip -n gtB link set gre1 down
ctl A watch >"$T/f1.log" 2>&1; ctl A watch >"$T/f2.log" 2>&1
t "no rebuild after 2 failures" bash -c "! grep -q 'recreating' $T/f1.log $T/f2.log"
ctl A watch >"$T/f3.log" 2>&1; cat "$T/f3.log"
t "rebuild on 3rd failure" grep -q 'recreating' "$T/f3.log"
ip -n gtB link set gre1 up
ctl A watch >/dev/null 2>&1
t "link restored, tunnel works again" pingA 10.10.10.2

echo "== 4b. ICMP dropped inside the tunnel, TCP works: no false rebuild"
ip netns exec gtB iptables -I INPUT -i gre1 -p icmp -j DROP
ip netns exec gtB python3 -c "import socket,time
s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); s.bind(('10.10.10.2',22)); s.listen(5)
while True:
  c,_=s.accept(); c.sendall(b'SSH-2.0-test\\r\\n'); c.close()" &
LPID=$!; sleep 1
t "ICMP really blocked" bash -c "! ip netns exec gtA ping -n -c 1 -W 1 10.10.10.2 >/dev/null 2>&1"
for i in 1 2 3 4; do ctl A watch >>"$T/tcp.log" 2>&1; done
t "watchdog never rebuilds when TCP:22 answers" bash -c "! grep -q 'recreating' $T/tcp.log"
run A bash "$SCRIPT" status >"$T/st.log" 2>&1
t "status reports UP via TCP:22" grep -q 'answers via TCP:22; ICMP blocked on path' "$T/st.log"
kill $LPID 2>/dev/null; wait $LPID 2>/dev/null

echo "== 4c. ICMP and TCP unanswered, but RX traffic flows: no rebuild"
: >"$T/rx.log"
for i in 1 2 3 4; do
  ip netns exec gtB ping -n -c 3 -i 0.2 10.10.10.1 >/dev/null 2>&1
  ctl A watch >>"$T/rx.log" 2>&1
done
t "watchdog keeps tunnel while RX packets increase" bash -c "! grep -Eq 'recreating|not answering' $T/rx.log"
ip netns exec gtB iptables -D INPUT -i gre1 -p icmp -j DROP
t "ICMP works again" pingA 10.10.10.2

echo "== 5. input validation"
for bad in "--remote 999.1.1.1" "--remote 10.200.0.2 --mtu 99999" "--remote 10.200.0.2 --name gre0" "--remote 10.200.0.2 --local-gre 10.10.10.1 --remote-gre 10.10.11.2"; do
  run A bash "$SCRIPT" install --role iran --local 10.200.0.1 --yes $bad >/dev/null 2>&1
  t "rejects: $bad" test $? -ne 0
done
run A bash -c "GRETUN_SOURCED=1 source '$SCRIPT'; is_ipv4 1.2.3.4 && ! is_ipv4 1.2.3 && ! is_ipv4 01.2.3.4 && ! is_usable_ip 127.0.0.1 && ! is_usable_ip 224.0.0.1 && is_usable_ip 8.8.8.8"
t "ip validators" test $? -eq 0

echo "== 6. systemd units are valid"
mkdir -p "$T/units"
printf '#!/bin/sh\n' >"$T/units/gretun-ctl"; chmod 755 "$T/units/gretun-ctl"
GRETUN_SOURCED=1 GRETUN_UNIT_DIR="$T/units" GRETUN_SBIN_DIR="$T/units" bash -c "source '$SCRIPT'; write_units"
cp "$T/units/gretun@.service" "$T/units/gretun@gre1.service"
if command -v systemd-analyze >/dev/null; then
  systemd-analyze verify "$T/units/gretun@gre1.service" "$T/units/gretun-watchdog.service" "$T/units/gretun-watchdog.timer" 2>&1 | tee "$T/verify.log"
  t "systemd-analyze verify (no errors about our units)" bash -c "! grep -Ei 'gretun.*(error|invalid|unknown|bad)' $T/verify.log"
fi

echo "== 7. uninstall"
run A bash "$SCRIPT" remove gre1 >"$T/rm.log" 2>&1; tail -n 4 "$T/rm.log"
t "interface gone (as seen by the script)" bash -c "$(declare -f seen); T=$T SHIM=$SHIM; ! seen A gre1"
t "state hidden (shim) / wire still there but untracked" test ! -f "$T/A/gre1"
t "no GRE rules left" test "$(rules A)" = 0
t "config removed" test ! -e "$T/A/etc/gre1.conf"
t "helper removed" test ! -e "$T/A/sbin/gretun-ctl"
t "sysctl + modules files removed" bash -c "test ! -e $T/A/sysctl.conf && test ! -e $T/A/modules.conf"
t "full uninstall on B" bash -c "$(declare -f run); T=$T SCRIPT=$SCRIPT SHIM=$SHIM; run B bash $SCRIPT uninstall >/dev/null 2>&1; test ! -e $T/B/etc/gre1.conf && test ! -e $T/B/sbin/gretun-ctl"
echo
echo "RESULT: $PASS passed, $FAIL failed"
[ $FAIL -eq 0 ]
