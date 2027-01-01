#!/usr/bin/env bash
# =============================================================================
#  GRE-TUN Persistent  (gretun.sh)
#  GRE tunnel installer for two Linux servers (Iran <-> Foreign) that survives
#  reboot / power-cycle and heals itself with a watchdog.
#
#  Inspired by Arash-Ariaye/GRE-TUN (MIT). Same defaults and flow:
#    interface gre1, 10.10.10.0/30 (Iran .1 / Foreign .2), MTU 1390, TTL 255.
#  License: MIT
# =============================================================================
set -uo pipefail

VERSION="1.1.0"

# ----- paths (overridable through environment, mainly for testing) -----------
CONF_DIR="${GRETUN_CONF_DIR:-/etc/gretun}"
SBIN_DIR="${GRETUN_SBIN_DIR:-/usr/local/sbin}"
UNIT_DIR="${GRETUN_UNIT_DIR:-/etc/systemd/system}"
SYSCTL_FILE="${GRETUN_SYSCTL_FILE:-/etc/sysctl.d/99-gretun.conf}"
MODULES_FILE="${GRETUN_MODULES_FILE:-/etc/modules-load.d/gretun.conf}"
STATE_DIR="${GRETUN_STATE_DIR:-/run/gretun}"
CTL_BIN="$SBIN_DIR/gretun-ctl"

DEF_MTU=1390
DEF_TTL=255
FAIL_LIMIT=3          # watchdog: consecutive failed checks before rebuilding

# =============================================================================
#  RUNTIME PART
#  These functions are copied into /usr/local/sbin/gretun-ctl, which is what
#  systemd runs at boot (service) and every 30s (watchdog timer).
# =============================================================================

log() {
  echo "gretun: $*"
  if [ -z "${JOURNAL_STREAM:-}" ] && command -v logger >/dev/null 2>&1; then
    logger -t gretun -- "$*" 2>/dev/null || true
  fi
  return 0
}

is_ipv4() {
  local ip=$1 o
  [[ $ip =~ ^(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})$ ]] || return 1
  for o in "${BASH_REMATCH[@]:1}"; do
    ((o <= 255)) || return 1
  done
  return 0
}

# a public/unicast IPv4 that makes sense as a tunnel endpoint
is_usable_ip() {
  is_ipv4 "$1" || return 1
  local first=${1%%.*}
  ((first != 0 && first != 127 && first < 224)) || return 1
  [ "$1" != "255.255.255.255" ]
}

is_valid_name() {
  [[ $1 =~ ^[a-z][a-z0-9]{0,10}$ ]] || return 1
  case $1 in gre0 | gretap0 | erspan0 | lo) return 1 ;; esac
  return 0
}

have_systemd() {
  [ -z "${GRETUN_NO_SYSTEMD:-}" ] && [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1
}

detect_src() { # local source address the kernel would use to reach $1
  ip -4 route get "$1" 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src"){print $(i+1); exit}}'
}

# Reads $CONF_DIR/<name>.conf into C_* globals (validated, never sourced).
conf_read() {
  local f="$CONF_DIR/$1.conf" k v
  C_ROLE="" C_LOCAL="" C_AUTO=0 C_REMOTE="" C_LGRE="" C_RGRE=""
  C_MTU="$DEF_MTU" C_TTL="$DEF_TTL" C_WD=1 C_PROBE=""
  is_valid_name "$1" || { log "invalid tunnel name: $1"; return 1; }
  [ -r "$f" ] || { log "config not found: $f"; return 1; }
  while IFS='=' read -r k v; do
    v=${v#\"}
    v=${v%\"}
    case $k in
      ROLE) C_ROLE=$v ;;
      LOCAL_PUBLIC_IP) C_LOCAL=$v ;;
      LOCAL_AUTO) C_AUTO=$v ;;
      REMOTE_PUBLIC_IP) C_REMOTE=$v ;;
      LOCAL_GRE_IP) C_LGRE=$v ;;
      REMOTE_GRE_IP) C_RGRE=$v ;;
      MTU) C_MTU=$v ;;
      TTL) C_TTL=$v ;;
      WATCHDOG) C_WD=$v ;;
      PROBE_PORT) C_PROBE=$v ;;
      *) ;;
    esac
  done <"$f"
  # shellcheck disable=SC2015
  is_usable_ip "$C_LOCAL" && is_usable_ip "$C_REMOTE" && is_ipv4 "${C_LGRE%/*}" \
    && [[ $C_LGRE =~ /[0-9]{1,2}$ ]] && is_ipv4 "$C_RGRE" \
    && [[ $C_MTU =~ ^[0-9]{3,4}$ ]] && [[ $C_TTL =~ ^[0-9]{1,3}$ ]] \
    && [[ $C_AUTO =~ ^[01]$ ]] && [[ $C_WD =~ ^[01]$ ]] && [[ $C_PROBE =~ ^[0-9]{0,5}$ ]] || {
    log "config $f is invalid"
    return 1
  }
  return 0
}

list_tunnels() { # prints tunnel names that have a config file
  local f n
  for f in "$CONF_DIR"/*.conf; do
    [ -e "$f" ] || continue
    n=${f##*/}
    n=${n%.conf}
    is_valid_name "$n" && echo "$n"
  done
  return 0
}

# does another tunnel config use the same remote public IP?
remote_used_by_other() {
  local me=$1 remote=$2 n
  for n in $(list_tunnels); do
    [ "$n" = "$me" ] && continue
    grep -q "^REMOTE_PUBLIC_IP=\"\?$remote\"\?$" "$CONF_DIR/$n.conf" 2>/dev/null && return 0
  done
  return 1
}

fw_add() { # allow GRE (IP protocol 47) to/from the remote; idempotent
  local r=$1
  command -v iptables >/dev/null 2>&1 || { log "iptables not found, skipping firewall rules"; return 0; }
  iptables -w -C INPUT -p gre -s "$r" -j ACCEPT 2>/dev/null \
    || iptables -w -I INPUT 1 -p gre -s "$r" -j ACCEPT || log "failed to add INPUT rule"
  iptables -w -C OUTPUT -p gre -d "$r" -j ACCEPT 2>/dev/null \
    || iptables -w -I OUTPUT 1 -p gre -d "$r" -j ACCEPT || log "failed to add OUTPUT rule"
  return 0
}

fw_del() {
  local r=$1
  command -v iptables >/dev/null 2>&1 || return 0
  while iptables -w -C INPUT -p gre -s "$r" -j ACCEPT 2>/dev/null; do
    iptables -w -D INPUT -p gre -s "$r" -j ACCEPT || break
  done
  while iptables -w -C OUTPUT -p gre -d "$r" -j ACCEPT 2>/dev/null; do
    iptables -w -D OUTPUT -p gre -d "$r" -j ACCEPT || break
  done
  return 0
}

iface_exists() { ip link show "$1" >/dev/null 2>&1; }

iface_delete() {
  local n=$1
  iface_exists "$n" || return 0
  ip link set "$n" down 2>/dev/null || true
  ip tunnel del "$n" 2>/dev/null || ip link delete "$n" 2>/dev/null || true
}

# Build (or rebuild from scratch) one tunnel. Safe to run any number of times.
tunnel_up() {
  local n=$1 lip d
  conf_read "$n" || return 1
  lip=$C_LOCAL
  if [ "$C_AUTO" = 1 ]; then
    d=$(detect_src "$C_REMOTE")
    [ -n "$d" ] && lip=$d
  fi
  modprobe ip_gre 2>/dev/null || true
  iface_delete "$n"
  if ! ip tunnel add "$n" mode gre local "$lip" remote "$C_REMOTE" ttl "$C_TTL"; then
    log "$n: 'ip tunnel add' failed (is the ip_gre module available?)"
    return 1
  fi
  if ! ip addr add "$C_LGRE" dev "$n" || ! ip link set "$n" mtu "$C_MTU" || ! ip link set "$n" up; then
    log "$n: failed to configure the interface"
    iface_delete "$n"
    return 1
  fi
  # loose reverse-path filter so replies via the tunnel are not dropped
  echo 2 >"/proc/sys/net/ipv4/conf/$n/rp_filter" 2>/dev/null || true
  echo 1 >/proc/sys/net/ipv4/ip_forward 2>/dev/null || true
  fw_add "$C_REMOTE"
  log "$n: tunnel up ($lip -> $C_REMOTE, inner $C_LGRE, mtu $C_MTU)"
  return 0
}

tunnel_down() {
  local n=$1
  if conf_read "$n"; then
    remote_used_by_other "$n" "$C_REMOTE" || fw_del "$C_REMOTE"
  fi
  iface_delete "$n"
  log "$n: tunnel down"
  return 0
}

# One watchdog pass for one tunnel.
# Is the far end of the tunnel reachable? Many Iran<->Foreign paths drop ICMP
# inside GRE while TCP works, so ICMP alone is not trusted.
# Usage: tunnel_probe <inner_ip> [probe_port]. Sets PROBE_METHOD (icmp | tcp:PORT).
tunnel_probe() {
  local ip=$1 want=${2:-} p
  PROBE_METHOD=""
  if ping -n -c 2 -W 2 "$ip" >/dev/null 2>&1; then PROBE_METHOD=icmp; return 0; fi
  for p in $want 22 443 80; do
    if timeout 2 bash -c "exec 3<>/dev/tcp/$ip/$p" >/dev/null 2>&1; then
      PROBE_METHOD="tcp:$p"
      return 0
    fi
  done
  return 1
}

rx_packets() { cat "/sys/class/net/$1/statistics/rx_packets" 2>/dev/null || echo 0; }

# rx_active <name>: 0 if the interface received packets since the last call
# (state kept in $STATE_DIR/<name>.rx). The first call only records a baseline.
rx_active() {
  local n=$1 f="$STATE_DIR/$1.rx" now old
  now=$(rx_packets "$n")
  old=$(cat "$f" 2>/dev/null || echo "")
  echo "$now" >"$f" 2>/dev/null || true
  [[ $old =~ ^[0-9]+$ ]] && ((now > old))
}

watch_one() {
  local n=$1 st cur want_lip fails_file fails
  conf_read "$n" || return 1
  [ "$C_WD" = 1 ] || return 0
  if have_systemd; then
    st=$(systemctl is-active "gretun@$n.service" 2>/dev/null || true)
    case $st in
      inactive | activating | deactivating) return 0 ;; # stopped on purpose / still starting
      *) ;;
    esac
  fi
  fails_file="$STATE_DIR/$n.fails"
  want_lip=$C_LOCAL
  if [ "$C_AUTO" = 1 ]; then
    cur=$(detect_src "$C_REMOTE")
    [ -n "$cur" ] && want_lip=$cur
  fi

  # keep sysctl + firewall rules in place (firewall reloads can wipe them)
  [ "$(cat /proc/sys/net/ipv4/ip_forward 2>/dev/null)" = 1 ] || echo 1 >/proc/sys/net/ipv4/ip_forward 2>/dev/null || true
  fw_add "$C_REMOTE"

  if ! iface_exists "$n"; then
    log "$n: interface missing, recreating"
    rm -f "$fails_file"
    tunnel_up "$n"
    return $?
  fi
  cur=$(ip -o tunnel show "$n" 2>/dev/null)
  if [[ $cur != *"remote $C_REMOTE"* || $cur != *"local $want_lip"* ]] \
    || ! ip -o link show "$n" 2>/dev/null | grep -Eq '[<,]UP[,>]' \
    || ! ip -4 -o addr show dev "$n" 2>/dev/null | grep -q "inet ${C_LGRE%/*}/"; then
    log "$n: configuration drifted or interface is down, recreating"
    rm -f "$fails_file"
    tunnel_up "$n"
    return $?
  fi
  if tunnel_probe "$C_RGRE" "$C_PROBE"; then
    rx_active "$n" || true
    rm -f "$fails_file"
    return 0
  fi
  if rx_active "$n"; then # probes unanswered but traffic still flows: keep it
    rm -f "$fails_file"
    return 0
  fi
  fails=$(cat "$fails_file" 2>/dev/null || echo 0)
  [[ $fails =~ ^[0-9]+$ ]] || fails=0
  fails=$((fails + 1))
  if ((fails >= FAIL_LIMIT)); then
    log "$n: $C_RGRE unreachable for $fails checks, recreating tunnel"
    rm -f "$fails_file"
    tunnel_up "$n"
    return $?
  fi
  echo "$fails" >"$fails_file" 2>/dev/null || true
  log "$n: $C_RGRE not answering to ICMP/TCP and no RX traffic ($fails/$FAIL_LIMIT)"
  return 0
}

ctl_main() {
  local cmd=${1:-} n=${2:-} rc=0
  mkdir -p "$STATE_DIR" 2>/dev/null && chmod 700 "$STATE_DIR" 2>/dev/null
  if command -v flock >/dev/null 2>&1 && exec 9>"$STATE_DIR/lock"; then
    flock -w 60 9 || log "could not get lock, continuing anyway"
  fi
  case $cmd in
    up)
      is_valid_name "$n" || { log "usage: gretun-ctl up <name>"; return 2; }
      tunnel_up "$n"
      ;;
    down)
      is_valid_name "$n" || { log "usage: gretun-ctl down <name>"; return 2; }
      tunnel_down "$n"
      ;;
    watch)
      for n in $(list_tunnels); do
        watch_one "$n" || rc=1
      done
      return $rc
      ;;
    *)
      echo "usage: gretun-ctl up|down <name> | watch"
      return 2
      ;;
  esac
}

# Functions that get copied into gretun-ctl
RUNTIME_FUNCS=(log is_ipv4 is_usable_ip is_valid_name have_systemd detect_src conf_read
  list_tunnels remote_used_by_other fw_add fw_del iface_exists iface_delete
  tunnel_up tunnel_down tunnel_probe rx_packets rx_active watch_one ctl_main)

# =============================================================================
#  INSTALLER / MENU PART
# =============================================================================

C_BOLD=""; C_RED=""; C_GREEN=""; C_YELLOW=""; C_OFF=""
if [ -t 1 ]; then
  C_BOLD=$'\e[1m'; C_RED=$'\e[31m'; C_GREEN=$'\e[32m'; C_YELLOW=$'\e[33m'; C_OFF=$'\e[0m'
fi

say() { echo "$*"; return 0; }
info() { echo "[INFO] $*"; return 0; }
ok() { echo "${C_GREEN}[OK]${C_OFF} $*"; return 0; }
warn() { echo "${C_YELLOW}[WARN]${C_OFF} $*"; return 0; }
err() { echo "${C_RED}[FAIL]${C_OFF} $*" >&2; return 0; }

ensure_root() {
  if [ "$(id -u)" -ne 0 ]; then
    err "This script must be run as root (use sudo)."
    exit 1
  fi
}

pause() { read -r -p "Press Enter to continue... " _ || true; }

# ----- validators used by prompts -------------------------------------------
v_ip() { is_usable_ip "$1"; }
v_role() { [[ $1 == 1 || $1 == 2 ]]; }
v_name() { is_valid_name "$1"; }
v_mtu() { [[ $1 =~ ^[0-9]{3,4}$ ]] && (($1 >= 576 && $1 <= 1500)); }

ip2int() { local a b c d; IFS=. read -r a b c d <<<"$1"; echo $(((a << 24) | (b << 16) | (c << 8) | d)); }

# both inner IPs must sit in the same /30 and be host addresses (.1/.2 of the block)
same_slash30() {
  local a b
  a=$(ip2int "$1"); b=$(ip2int "$2")
  (((a >> 2) == (b >> 2))) && (((a & 3) == 1 || (a & 3) == 2)) && (((b & 3) == 1 || (b & 3) == 2)) && ((a != b))
}

# ask VAR "Prompt" default validator
# If $VAR is already set (CLI flag) it is validated and used without prompting.
ask() {
  local var=$1 prompt=$2 def=$3 val=$4 ans
  ans=${!var:-}
  if [ -n "$ans" ]; then
    if "$val" "$ans"; then return 0; fi
    err "Invalid value for $var: $ans"
    exit 1
  fi
  while true; do
    echo
    echo "$prompt"
    if [ -n "$def" ]; then
      read -r -p "[$def] > " ans || exit 1
      ans=${ans:-$def}
    else
      read -r -p "> " ans || exit 1
    fi
    if "$val" "$ans"; then
      printf -v "$var" '%s' "$ans"
      return 0
    fi
    err "Invalid value, try again."
  done
}

ask_yn() { # ask_yn "Question" default(y|n)  -> returns 0 for yes
  local q=$1 def=$2 ans
  if [ -n "${ASSUME_YES:-}" ]; then return 0; fi
  echo
  echo "$q"
  while true; do
    read -r -p "[y/n, default $def] > " ans || exit 1
    ans=${ans:-$def}
    case $ans in
      [Yy]*) return 0 ;;
      [Nn]*) return 1 ;;
      *) ;;
    esac
  done
}

# ----- dependencies ----------------------------------------------------------
install_deps() {
  local missing=() pk
  command -v ip >/dev/null 2>&1 || missing+=(iproute2)
  command -v iptables >/dev/null 2>&1 || missing+=(iptables)
  command -v ping >/dev/null 2>&1 || missing+=(iputils)
  [ ${#missing[@]} -eq 0 ] && return 0
  say "Installing missing packages: ${missing[*]}"
  if command -v apt-get >/dev/null 2>&1; then
    local apt=()
    for pk in "${missing[@]}"; do [ "$pk" = iputils ] && apt+=(iputils-ping) || apt+=("$pk"); done
    DEBIAN_FRONTEND=noninteractive apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "${apt[@]}"
  elif command -v dnf >/dev/null 2>&1; then
    local rpm=()
    for pk in "${missing[@]}"; do [ "$pk" = iproute2 ] && rpm+=(iproute) || rpm+=("$pk"); done
    dnf install -y "${rpm[@]}"
  elif command -v yum >/dev/null 2>&1; then
    local rpm=()
    for pk in "${missing[@]}"; do [ "$pk" = iproute2 ] && rpm+=(iproute) || rpm+=("$pk"); done
    yum install -y "${rpm[@]}"
  else
    err "Unsupported package manager. Please install: ${missing[*]}"
    return 1
  fi
}

# ----- file generation -------------------------------------------------------
build_ctl() {
  echo '#!/usr/bin/env bash'
  echo "# Generated by gretun.sh $VERSION - runtime helper for gretun@.service and the watchdog."
  echo 'set -uo pipefail'
  declare -p CONF_DIR STATE_DIR DEF_MTU DEF_TTL FAIL_LIMIT
  declare -f "${RUNTIME_FUNCS[@]}"
  echo 'ctl_main "$@"'
}

write_units() {
  cat >"$UNIT_DIR/gretun@.service" <<EOF
[Unit]
Description=GRE tunnel %i (gretun)
Documentation=https://github.com/omiddev96/GRE-TUN-Persistent
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=$CTL_BIN up %i
ExecStop=$CTL_BIN down %i

[Install]
WantedBy=multi-user.target
EOF
  cat >"$UNIT_DIR/gretun-watchdog.service" <<EOF
[Unit]
Description=GRE tunnel watchdog (gretun)
After=network-online.target

[Service]
Type=oneshot
ExecStart=$CTL_BIN watch
EOF
  cat >"$UNIT_DIR/gretun-watchdog.timer" <<EOF
[Unit]
Description=Run the GRE tunnel watchdog every 30 seconds

[Timer]
OnBootSec=60
OnUnitActiveSec=30
AccuracySec=5

[Install]
WantedBy=timers.target
EOF
  chmod 644 "$UNIT_DIR"/gretun@.service "$UNIT_DIR"/gretun-watchdog.service "$UNIT_DIR"/gretun-watchdog.timer
}

install_files() {
  mkdir -p "$CONF_DIR" "$SBIN_DIR" "$(dirname "$SYSCTL_FILE")" "$(dirname "$MODULES_FILE")"
  chmod 700 "$CONF_DIR"
  build_ctl >"$CTL_BIN.tmp" && chmod 755 "$CTL_BIN.tmp" && mv -f "$CTL_BIN.tmp" "$CTL_BIN"
  printf '# created by gretun.sh\nnet.ipv4.ip_forward = 1\n' >"$SYSCTL_FILE"
  printf '# created by gretun.sh\nip_gre\n' >"$MODULES_FILE"
  chmod 644 "$SYSCTL_FILE" "$MODULES_FILE"
  if have_systemd; then
    mkdir -p "$UNIT_DIR"
    write_units
    systemctl daemon-reload
  fi
}

# ----- legacy service from the original script -------------------------------
handle_legacy() {
  local legacy=/etc/systemd/system/gre-tunnel.service
  [ -f "$legacy" ] || return 0
  warn "Found the old service from the original script (gre-tunnel.service)."
  if ask_yn "Disable and remove it so it does not fight with this one? (its config /etc/gre-tunnel.conf is kept)" y; then
    have_systemd && systemctl disable --now gre-tunnel.service >/dev/null 2>&1
    rm -f "$legacy" /usr/local/bin/gre.sh
    have_systemd && systemctl daemon-reload
    ok "Old service removed."
  fi
}

write_conf() {
  local f="$CONF_DIR/$NAME.conf"
  (
    umask 077
    cat >"$f.tmp" <<EOF
NAME="$NAME"
ROLE="$ROLE"
LOCAL_PUBLIC_IP="$LOCAL_PUBLIC_IP"
LOCAL_AUTO="$LOCAL_AUTO"
REMOTE_PUBLIC_IP="$REMOTE_PUBLIC_IP"
LOCAL_GRE_IP="$LOCAL_GRE_IP"
REMOTE_GRE_IP="$REMOTE_GRE_IP"
MTU="$MTU"
TTL="$DEF_TTL"
WATCHDOG="$WATCHDOG"
EOF
  ) && mv -f "$f.tmp" "$f" && chmod 600 "$f"
}

# ----- multi-tunnel helpers --------------------------------------------------
# One server can hold many tunnels (1 Iran <-> many Foreign, or many Iran <-> 1
# Foreign). Each tunnel needs its own interface name and its own /30 block.

int2ip() { echo "$((($1 >> 24) & 255)).$((($1 >> 16) & 255)).$((($1 >> 8) & 255)).$(($1 & 255))"; }

next_free_name() { # first greN (N>=1) without a config file
  local i=1
  while [ -e "$CONF_DIR/gre$i.conf" ]; do i=$((i + 1)); done
  echo "gre$i"
}

used_blocks() { # prints the /30 block number (ip>>2) of every configured tunnel except $1
  local skip=${1:-} n k v
  for n in $(list_tunnels); do
    [ "$n" = "$skip" ] && continue
    while IFS='=' read -r k v; do
      v=${v#\"}; v=${v%\"}; v=${v%/*}
      case $k in LOCAL_GRE_IP | REMOTE_GRE_IP) is_ipv4 "$v" && echo $(($(ip2int "$v") >> 2)) ;; *) ;; esac
    done <"$CONF_DIR/$n.conf"
  done
  return 0
}

next_free_pair() { # next_free_pair SKIP_NAME -> "host1 host2" of the first unused /30 from 10.10.10.0
  local used b
  used=" $(used_blocks "${1:-}" | sort -un | tr '\n' ' ') "
  b=$(($(ip2int 10.10.10.0) >> 2))
  while [[ $used == *" $b "* ]]; do b=$((b + 1)); done
  echo "$(int2ip $(((b << 2) + 1))) $(int2ip $(((b << 2) + 2)))"
}

subnet_used_by_other() { # subnet_used_by_other NAME IP -> 0 if another tunnel uses that /30
  local b
  b=$(($(ip2int "$2") >> 2))
  [[ " $(used_blocks "$1" | tr '\n' ' ') " == *" $b "* ]]
}

# ----- setup -----------------------------------------------------------------
setup_tunnel() {
  local detected def_l def_r lcidr pair
  ensure_root
  install_deps || return 1

  echo
  echo "$C_BOLD=== Configure GRE tunnel ===$C_OFF"
  echo "1) Iran server"
  echo "2) Foreign server"
  ask ROLE "Select the role of THIS server [1-2]" "" v_role

  if [ -n "$(list_tunnels)" ]; then
    info "Existing tunnels: $(list_tunnels | tr '\n' ' ')"
    info "Add one tunnel per remote server; each gets its own name and /30 block."
  fi
  ask NAME "Tunnel interface name" "$(next_free_name)" v_name
  if [ -f "$CONF_DIR/$NAME.conf" ]; then
    warn "A tunnel named $NAME already exists."
    ask_yn "Overwrite it?" n || return 1
  fi

  detected=$(detect_src 1.1.1.1)
  LOCAL_AUTO=0
  if [ -z "${LOCAL_PUBLIC_IP:-}" ]; then
    ask LOCAL_PUBLIC_IP "Public IPv4 of THIS server (auto-detected)" "$detected" v_ip
    [ "$LOCAL_PUBLIC_IP" = "$detected" ] && LOCAL_AUTO=1
  else
    ask LOCAL_PUBLIC_IP "" "" v_ip
    [ "${LOCAL_AUTO_REQ:-}" = 1 ] && LOCAL_AUTO=1
  fi
  pair=$(next_free_pair "$NAME")
  if [ "$ROLE" = 1 ]; then
    def_l=${pair% *}; def_r=${pair#* }
    ask REMOTE_PUBLIC_IP "Public IPv4 of the FOREIGN server" "" v_ip
  else
    def_l=${pair#* }; def_r=${pair% *}
    ask REMOTE_PUBLIC_IP "Public IPv4 of the IRAN server" "" v_ip
  fi
  if [ "$LOCAL_PUBLIC_IP" = "$REMOTE_PUBLIC_IP" ]; then
    err "Local and remote public IP are the same."
    return 1
  fi
  ask TUN_LOCAL "Private tunnel IP of THIS server (/30)" "$def_l" v_ip
  ask TUN_REMOTE "Private tunnel IP of the OTHER server" "$def_r" v_ip
  if ! same_slash30 "$TUN_LOCAL" "$TUN_REMOTE"; then
    err "The two private IPs must be the two hosts of one /30 block (e.g. 10.10.10.1 and 10.10.10.2)."
    return 1
  fi
  if subnet_used_by_other "$NAME" "$TUN_LOCAL"; then
    err "The /30 block of $TUN_LOCAL is already used by another tunnel. Next free pair: $(next_free_pair "$NAME")"
    return 1
  fi
  ask MTU "MTU of the tunnel (576-1500)" "$DEF_MTU" v_mtu
  if [ -z "${WATCHDOG:-}" ]; then
    if ask_yn "Enable the watchdog (checks every 30s and rebuilds the tunnel if it is down)?" y; then WATCHDOG=1; else WATCHDOG=0; fi
  fi
  LOCAL_GRE_IP="$TUN_LOCAL/30"
  REMOTE_GRE_IP="$TUN_REMOTE"
  lcidr=$LOCAL_GRE_IP

  echo
  echo "---------------------------------------------"
  echo " Role                 : $([ "$ROLE" = 1 ] && echo 'Iran' || echo 'Foreign')"
  echo " Interface            : $NAME"
  echo " Local public         : $LOCAL_PUBLIC_IP$([ "$LOCAL_AUTO" = 1 ] && echo ' (auto)')"
  echo " Remote public        : $REMOTE_PUBLIC_IP"
  echo " Tunnel IP (here)     : $lcidr"
  echo " Tunnel IP (other)    : $REMOTE_GRE_IP"
  echo " MTU                  : $MTU"
  echo " Watchdog             : $([ "$WATCHDOG" = 1 ] && echo on || echo off)"
  echo "---------------------------------------------"
  ask_yn "Continue?" y || { say "Cancelled."; return 1; }

  handle_legacy
  have_systemd && systemctl stop "gretun@$NAME.service" >/dev/null 2>&1
  install_files
  write_conf || { err "Could not write config."; return 1; }
  ok "Config saved: $CONF_DIR/$NAME.conf"

  if have_systemd; then
    systemctl enable "gretun@$NAME.service" >/dev/null 2>&1
    if ! systemctl restart "gretun@$NAME.service"; then
      err "Service failed to start. See: journalctl -u gretun@$NAME"
      return 1
    fi
    if [ "$WATCHDOG" = 1 ]; then
      systemctl enable --now gretun-watchdog.timer >/dev/null 2>&1
      ok "Boot service + watchdog enabled."
    else
      ok "Boot service enabled (watchdog off)."
    fi
  else
    warn "systemd not found: the tunnel is up now but will NOT come back after a reboot."
    "$CTL_BIN" up "$NAME"
  fi
  echo
  check_inner "$NAME" 3
  echo
  say "Now run the same script on the OTHER server and choose the opposite role."
}

probe_msg() { # human-readable result of tunnel_probe
  case $PROBE_METHOD in
    icmp) echo "$C_RGRE answers via ICMP" ;;
    tcp:*) echo "$C_RGRE answers via TCP:${PROBE_METHOD#tcp:}; ICMP blocked on path" ;;
    *) echo "RX traffic active; ICMP/TCP probe unanswered" ;;
  esac
}

# inner_check <name>: probe, then fall back to RX activity over ~3 seconds
inner_check() {
  local n=$1 a b
  if tunnel_probe "$C_RGRE" "$C_PROBE"; then return 0; fi
  PROBE_METHOD=""
  a=$(rx_packets "$n"); sleep 3; b=$(rx_packets "$n")
  ((b > a)) && { PROBE_METHOD=rx; return 0; }
  return 1
}

check_inner() { # check_inner name tries
  local n=$1 tries=$2 i
  conf_read "$n" || return 1
  for ((i = 0; i < tries; i++)); do
    if inner_check "$n"; then
      ok "Tunnel is UP ($(probe_msg))"
      return 0
    fi
  done
  warn "Tunnel is DOWN - $C_RGRE does not answer yet. If the other server is not configured yet, that is normal."
  return 1
}

pick_tunnel() { # sets PICKED to a tunnel name, or "all" when allow_all=1
  local allow_all=${1:-0} names n
  # shellcheck disable=SC2207
  names=($(list_tunnels))
  PICKED=""
  if [ ${#names[@]} -eq 0 ]; then
    warn "No tunnels configured."
    return 1
  fi
  if [ ${#names[@]} -eq 1 ] && [ "$allow_all" = 0 ]; then PICKED=${names[0]}; return 0; fi
  echo "Tunnels:"
  for n in "${names[@]}"; do echo "  - $n"; done
  [ "$allow_all" = 1 ] && echo "  - all"
  while true; do
    read -r -p "Name > " n || return 1
    if [ "$n" = all ] && [ "$allow_all" = 1 ]; then PICKED=all; return 0; fi
    [ -f "$CONF_DIR/$n.conf" ] && v_name "$n" && { PICKED=$n; return 0; }
    err "Unknown tunnel."
  done
}

# ----- status ----------------------------------------------------------------
status_one() {
  local n=$1 cur
  echo
  echo "$C_BOLD== $n ==$C_OFF"
  conf_read "$n" || return 1
  echo "Role: $([ "$C_ROLE" = 1 ] && echo Iran || echo Foreign) | local $C_LOCAL -> remote $C_REMOTE | inner $C_LGRE <-> $C_RGRE | mtu $C_MTU | watchdog $([ "$C_WD" = 1 ] && echo on || echo off)"
  if iface_exists "$n"; then
    ok "Interface $n exists."
    ip -o link show "$n" | sed 's/^/    /'
    cur=$(ip -o tunnel show "$n" 2>/dev/null); [ -n "$cur" ] && echo "    $cur"
  else
    warn "Interface $n is MISSING."
  fi
  if ping -n -c 1 -W 2 "$C_REMOTE" >/dev/null 2>&1; then ok "Remote public IP $C_REMOTE reachable."
  else warn "Remote public IP $C_REMOTE not answering to ping (may just block ICMP)."; fi
  if inner_check "$n"; then ok "Inner tunnel UP ($(probe_msg))"
  else err "Inner tunnel DOWN ($C_RGRE: no ICMP, no TCP, no RX traffic)"; fi
  if command -v iptables >/dev/null 2>&1; then
    if iptables -w -C INPUT -p gre -s "$C_REMOTE" -j ACCEPT 2>/dev/null && iptables -w -C OUTPUT -p gre -d "$C_REMOTE" -j ACCEPT 2>/dev/null; then
      ok "Firewall GRE rules present."
    else warn "Firewall GRE rules missing."; fi
  fi
  if have_systemd; then
    echo "Boot service : enabled=$(systemctl is-enabled "gretun@$n.service" 2>/dev/null || echo no)  active=$(systemctl is-active "gretun@$n.service" 2>/dev/null || echo no)"
    echo "Watchdog timer: enabled=$(systemctl is-enabled gretun-watchdog.timer 2>/dev/null || echo no)  active=$(systemctl is-active gretun-watchdog.timer 2>/dev/null || echo no)"
  fi
}

status_all() {
  local n any=0
  for n in $(list_tunnels); do any=1; status_one "$n"; done
  [ $any = 1 ] || warn "No tunnels configured."
  if have_systemd && [ $any = 1 ]; then
    echo
    echo "Recent logs: journalctl -u 'gretun@*' -u gretun-watchdog -n 30"
  fi
}

# ----- restart ---------------------------------------------------------------
restart_tunnel() {
  local n=$1
  ensure_root
  [ -x "$CTL_BIN" ] || { err "gretun is not installed."; return 1; }
  if have_systemd; then systemctl restart "gretun@$n.service"; else "$CTL_BIN" up "$n"; fi || return 1
  check_inner "$n" 3
}

# ----- remove / uninstall ----------------------------------------------------
cleanup_shared() {
  if have_systemd; then
    systemctl disable --now gretun-watchdog.timer >/dev/null 2>&1
    systemctl stop gretun-watchdog.service >/dev/null 2>&1
    rm -f "$UNIT_DIR/gretun@.service" "$UNIT_DIR/gretun-watchdog.service" "$UNIT_DIR/gretun-watchdog.timer"
    systemctl daemon-reload
  fi
  rm -f "$CTL_BIN" "$SYSCTL_FILE" "$MODULES_FILE"
  rm -rf "$STATE_DIR"
  rmdir "$CONF_DIR" 2>/dev/null || true
}

remove_tunnel() {
  local n=$1
  ensure_root
  have_systemd && { systemctl disable --now "gretun@$n.service" >/dev/null 2>&1; systemctl reset-failed "gretun@$n.service" >/dev/null 2>&1; }
  if [ -x "$CTL_BIN" ]; then "$CTL_BIN" down "$n"; else
    iface_delete "$n"
    conf_read "$n" && fw_del "$C_REMOTE"
  fi
  rm -f "$CONF_DIR/$n.conf" "$STATE_DIR/$n.fails"
  ok "Tunnel $n removed."
  if [ -z "$(list_tunnels)" ]; then
    cleanup_shared
    ok "No tunnels left: service, timer, helper, sysctl and module files removed."
  fi
}

uninstall_all() {
  local n
  ensure_root
  for n in $(list_tunnels); do remove_tunnel "$n"; done
  cleanup_shared
  ok "gretun fully uninstalled."
  say "Note: net.ipv4.ip_forward stays enabled until the next reboot (other services may need it)."
}

# ----- Optional TCP data path via existing GRE -------------------------------
# Embedded so that bash <(curl ...) works even without a checkout.
vless_gre() {
  local name=$1
  shift
  conf_read "$name" || return 1
  command -v python3 >/dev/null 2>&1 || { err "Python 3 is required for this optional command."; return 1; }
  python3 - "$name" "$C_ROLE" "$C_LGRE" "$C_RGRE" "$@" <<'GRETUN_VLESS_PY'
import argparse
import getpass
import http.cookiejar
import ipaddress
import json
import os
import pathlib
import re
import socket
import ssl
import subprocess
import sys
import tempfile
import urllib.parse
import urllib.request
import uuid

name, role, local_cidr, remote = sys.argv[1:5]
local = str(ipaddress.IPv4Interface(local_cidr).ip)
remote = str(ipaddress.IPv4Address(remote))
parser = argparse.ArgumentParser(prog="gretun.sh vless " + name,
    description="Generate TLS-protected VLESS/TCP over your configured GRE interface.")
parser.add_argument("--port", type=int, default=24443)
parser.add_argument("--sni", help="DNS name covered by the foreign server certificate")
parser.add_argument("--cert", help="Foreign TLS fullchain PEM file")
parser.add_argument("--key", help="Foreign TLS private-key PEM file")
parser.add_argument("--out-dir", default=".", help="Existing directory for private output bundle")
parser.add_argument("--panel-url", help="Local 3x-ui base URL, including its web base path")
parser.add_argument("--apply", action="store_true", help="Explicitly create a new inbound through 3x-ui API")
parser.add_argument("--check", action="store_true", help="Iran: verify TCP and trusted TLS to the foreign GRE IP")
parser.add_argument("--interactive", action="store_true")
args = parser.parse_args(sys.argv[5:])

def fail(message):
    raise SystemExit("ERROR: " + message)

def prompt(label, default=None):
    if default is not None:
        label += " [" + str(default) + "]"
    with open("/dev/tty", "w", encoding="utf-8") as tty:
        tty.write(label + ": ")
        tty.flush()
    with open("/dev/tty", "r", encoding="utf-8") as tty:
        value = tty.readline().strip()
    return value or default or ""

if args.interactive:
    if role == "1":
        args.check = True
    args.port = int(prompt("TCP port", args.port))
    args.sni = prompt("TLS certificate DNS name", args.sni)
    if not args.check:
        args.cert = prompt("Existing foreign TLS fullchain PEM path", args.cert)
        args.key = prompt("Existing foreign TLS private-key PEM path", args.key)
        args.out_dir = prompt("Existing output directory", args.out_dir)
        args.apply = prompt("Create a new inbound in existing local 3x-ui? y/N", "n").lower() == "y"
        if args.apply:
            args.panel_url = prompt("Panel base URL (include web base path)", "http://127.0.0.1:2053/")

if not 1 <= args.port <= 65535:
    fail("Port must be 1..65535.")
if not args.sni or not re.fullmatch(r"(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", args.sni):
    fail("Use the actual DNS name of a trusted certificate (not an IP).")
if role not in ("1", "2") or local == remote:
    fail("Invalid GRE role or peer address.")
net = ipaddress.IPv4Interface(local_cidr).network
if ipaddress.IPv4Address(remote) not in net:
    fail("The peer does not belong to this GRE subnet.")

if args.check:
    if role != "1":
        fail("Run --check on the Iran side.")
    if args.apply or args.panel_url:
        fail("--check cannot apply panel settings.")
    try:
        # Bind to the GRE source; verify the destination route and certificate.
        route = subprocess.check_output(["ip", "-j", "-4", "route", "get", remote,
                                         "from", local], text=True, timeout=5)
        if json.loads(route)[0].get("dev") != name:
            fail("Peer route does not use " + name + ".")
        with socket.create_connection((remote, args.port), timeout=5, source_address=(local, 0)) as raw:
            with ssl.create_default_context().wrap_socket(raw, server_hostname=args.sni) as tls:
                print("OK: TCP + trusted TLS reached %s:%d via %s (%s)" %
                      (remote, args.port, name, tls.version()))
        print("This is not a VLESS authentication or Internet egress test.")
    except (OSError, ValueError, IndexError, subprocess.SubprocessError) as exc:
        fail("TCP/TLS check failed: " + str(exc))
    raise SystemExit(0)

if role != "2":
    fail("Generate the bundle on the foreign server; use --check in Iran.")
if args.panel_url and not args.apply:
    fail("--panel-url requires --apply.")
if args.apply and not args.panel_url:
    fail("--apply requires --panel-url.")
if not args.cert or not args.key:
    fail("Existing valid public TLS certificate and key are required. No insecure TLS fallback.")
cert = pathlib.Path(args.cert).resolve()
key = pathlib.Path(args.key).resolve()
if not cert.is_file() or not key.is_file():
    fail("TLS certificate or key file does not exist.")
try:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(str(cert), str(key), password="")
    validity = subprocess.run(["openssl", "x509", "-in", str(cert), "-noout",
                              "-checkend", "0"], capture_output=True, text=True, timeout=5)
    checked = subprocess.run(["openssl", "x509", "-in", str(cert), "-noout",
                              "-checkhost", args.sni], capture_output=True, text=True, timeout=5)
    if validity.returncode != 0 or checked.returncode != 0 or "does match certificate" not in checked.stdout:
        fail("TLS certificate is expired or does not match SNI.")
except (OSError, ssl.SSLError, subprocess.SubprocessError) as exc:
    fail("TLS certificate/key validation failed: " + str(exc))
outroot = pathlib.Path(args.out_dir).resolve()
if not outroot.is_dir():
    fail("Output directory does not exist.")
os.umask(0o077)
ident = str(uuid.uuid4())
tag = "gre-" + name + "-tcp-" + str(args.port)
stream = {"network": "tcp", "security": "tls",
          "tcpSettings": {"header": {"type": "none"}}}
server_stream = dict(stream, tlsSettings={"certificates": [
    {"certificateFile": str(cert), "keyFile": str(key)}]})
client_stream = dict(stream, tlsSettings={"serverName": args.sni, "allowInsecure": False})
clients = {"clients": [{"id": ident, "email": tag, "enable": True,
                        "flow": "", "totalGB": 0, "expiryTime": 0, "limitIp": 0}],
           "decryption": "none", "fallbacks": []}
sniff = {"enabled": False, "destOverride": [], "routeOnly": False}
inbound = {"listen": local, "port": args.port, "protocol": "vless",
           "tag": tag, "settings": clients, "streamSettings": server_stream, "sniffing": sniff}
# Compatibility with the 3x-ui v2.x API: nested fields use JSON strings.
panel = {"up": 0, "down": 0, "total": 0, "remark": tag, "enable": True,
         "expiryTime": 0, "listen": local, "port": args.port, "protocol": "vless",
         "settings": json.dumps(clients), "streamSettings": json.dumps(server_stream),
         "sniffing": json.dumps(sniff)}
outbound = {"tag": tag, "protocol": "vless",
            "settings": {"vnext": [{"address": local, "port": args.port,
                                    "users": [{"id": ident, "encryption": "none", "flow": ""}]}]},
            "streamSettings": client_stream}
query = urllib.parse.urlencode({"type": "tcp", "security": "tls", "sni": args.sni,
                                "encryption": "none", "headerType": "none"})
uri = "vless://%s@%s:%d?%s#%s" % (ident, local, args.port, query, tag)
bundle = pathlib.Path(tempfile.mkdtemp(prefix=tag + "-", dir=outroot))
def save(filename, value):
    with open(bundle / filename, "x", encoding="utf-8") as f:
        f.write(json.dumps(value, indent=2) + "\n" if not isinstance(value, str) else value + "\n")
save("3xui-inbound.json", panel)
save("xray-inbound.json", inbound)
save("iran-outbound.json", outbound)
save("iran-vless-uri.txt", uri)
print("Private bundle: " + str(bundle))
print("Foreign GRE listen: %s:%d; Iran peer: %s" % (local, args.port, remote))
print("Import iran-outbound.json or iran-vless-uri.txt in Iran; add only an explicit routing rule for your test inbound.")
if not args.apply:
    print("Preview only: nothing installed or changed in 3x-ui.")
    raise SystemExit(0)

# Deliberately never rewrite existing panel records or routing.
u = urllib.parse.urlsplit(args.panel_url)
if u.scheme not in ("http", "https") or not u.hostname or u.username or u.password or u.query or u.fragment:
    fail("Invalid panel base URL.")
if u.scheme == "http" and u.hostname not in ("127.0.0.1", "::1", "localhost"):
    fail("Plain HTTP panel authentication is allowed only on loopback.")
base = args.panel_url.rstrip("/")
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None
jar = http.cookiejar.CookieJar()
opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar), NoRedirect(),
                                     urllib.request.ProxyHandler({}))
def request(path, data=None, bearer=None, form=False):
    headers = {"Accept": "application/json", "X-Requested-With": "XMLHttpRequest"}
    if bearer:
        headers["Authorization"] = "Bearer " + bearer
    if data is not None:
        if form:
            data = urllib.parse.urlencode(data).encode()
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        else:
            data = json.dumps(data).encode()
            headers["Content-Type"] = "application/json"
    req = urllib.request.Request(base + path, data=data, headers=headers)
    try:
        with opener.open(req, timeout=12) as res:
            obj = json.load(res)
    except (OSError, ValueError):
        fail("Panel request failed. Check URL, certificate/login and panel status; do not retry an uncertain create.")
    if not isinstance(obj, dict) or obj.get("success") is not True:
        fail("Panel rejected request. Inspect local panel logs; no automatic retry.")
    return obj.get("obj")

try:
    # Validate that the selected address is assigned on the exact GRE interface.
    link = json.loads(subprocess.check_output(
        ["ip", "-j", "-4", "addr", "show", "dev", name], text=True, timeout=5))
    if not any(a.get("local") == local for dev in link for a in dev.get("addr_info", [])):
        fail("Selected address is not assigned on the GRE interface.")
    # Verify the TCP port is free; the panel list below also checks collisions.
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind((local, args.port))
except (OSError, ValueError, subprocess.SubprocessError):
    fail("GRE address is not present or TCP port is in use.")
bearer = getpass.getpass("3x-ui API token (leave empty for username/password): ").strip()
if not bearer:
    user = prompt("3x-ui username")
    pw = getpass.getpass("3x-ui password: ")
    request("/login", {"username": user, "password": pw}, form=True)
    del pw
entries = request("/panel/api/inbounds/list", bearer=bearer)
if not isinstance(entries, list):
    fail("Unexpected panel list response.")
for row in entries:
    if str(row.get("port")) == str(args.port) or row.get("remark") == tag:
        fail("Port or remark already exists. Existing inbound was not touched.")
request("/panel/api/inbounds/add", panel, bearer=bearer)
rows = request("/panel/api/inbounds/list", bearer=bearer)
def matches(row):
    settings = row.get("settings", {})
    if isinstance(settings, str):
        settings = json.loads(settings)
    stream_settings = row.get("streamSettings", {})
    if isinstance(stream_settings, str):
        stream_settings = json.loads(stream_settings)
    return (row.get("remark") == tag and str(row.get("port")) == str(args.port)
            and row.get("listen") == local and row.get("protocol") == "vless"
            and stream_settings.get("security") == "tls"
            and stream_settings.get("network") in ("tcp", "raw")
            and any(c.get("id") == ident for c in settings.get("clients", [])))
if not isinstance(rows, list) or not any(matches(row) for row in rows):
    fail("Create could not be verified. Inspect panel before another attempt; bundle retained.")
print("OK: new 3x-ui inbound record verified. Check Xray listener and test from Iran.")
GRETUN_VLESS_PY
}

# ----- menu / CLI ------------------------------------------------------------
show_menu() {
  while true; do
    clear 2>/dev/null || true
    echo "$C_BOLD==========================================="
    echo "   GRE Tunnel (persistent) v$VERSION"
    echo "   Survives reboots, self-heals with a watchdog"
    echo "===========================================$C_OFF"
    echo "1) Setup tunnel (add one per remote server)"
    echo "2) Status"
    echo "3) Restart"
    echo "4) Remove one tunnel"
    echo "5) Full uninstall"
    echo "6) VLESS TCP over GRE (generate or check) "
    echo "0) Exit"
    echo
    read -r -p "Choose [0-6] > " CHOICE || exit 0
    case $CHOICE in
      1) ROLE="" NAME="" LOCAL_PUBLIC_IP="" REMOTE_PUBLIC_IP="" TUN_LOCAL="" TUN_REMOTE="" MTU="" WATCHDOG=""; setup_tunnel; pause ;;
      2) status_all; pause ;;
      3) ensure_root; pick_tunnel 1 && { if [ "$PICKED" = all ]; then for n in $(list_tunnels); do restart_tunnel "$n"; done; else restart_tunnel "$PICKED"; fi; }; pause ;;
      4) ensure_root; pick_tunnel 0 && ask_yn "Remove tunnel $PICKED?" n && remove_tunnel "$PICKED"; pause ;;
      5) ensure_root; ask_yn "Remove ALL tunnels and everything gretun installed?" n && uninstall_all; pause ;;
      6) pick_tunnel 0 && vless_gre "$PICKED" --interactive; pause ;;
      0) exit 0 ;;
      *) warn "Invalid option"; sleep 1 ;;
    esac
  done
}

usage() {
  cat <<EOF
gretun.sh $VERSION - persistent GRE tunnel

  gretun.sh                      interactive menu
  gretun.sh install [options]    non-interactive setup
      --role iran|foreign        role of this server
      --remote IP                public IPv4 of the other server
      --local IP                 public IPv4 of this server (default: auto-detect)
      --name NAME                interface name (default gre1)
      --local-gre IP --remote-gre IP   inner IPs (defaults 10.10.10.1/.2 by role)
      --mtu N                    default $DEF_MTU
      --no-watchdog              do not enable the watchdog
      --yes                      answer yes to all questions
  gretun.sh vless NAME --interactive   generate/check VLESS/TCP on configured GRE
  gretun.sh vless NAME --help          TLS, panel API and TCP check options
  gretun.sh status
  gretun.sh restart [NAME]
  gretun.sh remove NAME
  gretun.sh uninstall            remove everything gretun installed
EOF
}

main() {
  ROLE="" NAME="" LOCAL_PUBLIC_IP="" REMOTE_PUBLIC_IP="" TUN_LOCAL="" TUN_REMOTE="" MTU="" WATCHDOG="" ASSUME_YES=""
  local cmd=${1:-menu}
  [ $# -gt 0 ] && shift
  case $cmd in
    menu) ensure_root; show_menu ;;
    install)
      while [ $# -gt 0 ]; do
        case $1 in
          --role) case ${2:-} in iran | 1) ROLE=1 ;; foreign | kharej | 2) ROLE=2 ;; *) err "bad --role"; exit 1 ;; esac; shift 2 ;;
          --remote) REMOTE_PUBLIC_IP=${2:-}; shift 2 ;;
          --local) LOCAL_PUBLIC_IP=${2:-}; shift 2 ;;
          --name) NAME=${2:-}; shift 2 ;;
          --local-gre) TUN_LOCAL=${2:-}; shift 2 ;;
          --remote-gre) TUN_REMOTE=${2:-}; shift 2 ;;
          --mtu) MTU=${2:-}; shift 2 ;;
          --no-watchdog) WATCHDOG=0; shift ;;
          --yes | -y) ASSUME_YES=1; shift ;;
          *) usage; exit 1 ;;
        esac
      done
      : "${NAME:=gre1}" "${MTU:=$DEF_MTU}" "${WATCHDOG:=1}"
      if [ -z "$ROLE" ] || [ -z "$REMOTE_PUBLIC_IP" ]; then usage; exit 1; fi
      if [ -z "$LOCAL_PUBLIC_IP" ]; then
        LOCAL_PUBLIC_IP=$(detect_src "$REMOTE_PUBLIC_IP")
        LOCAL_AUTO_REQ=1
      fi
      if [ "$ROLE" = 1 ]; then : "${TUN_LOCAL:=10.10.10.1}" "${TUN_REMOTE:=10.10.10.2}"; else : "${TUN_LOCAL:=10.10.10.2}" "${TUN_REMOTE:=10.10.10.1}"; fi
      setup_tunnel
      ;;
    vless)
      if [ -z "${1:-}" ] || ! is_valid_name "$1"; then usage; exit 1; fi
      local name=$1; shift
      if [ $# -eq 0 ]; then set -- --interactive; fi
      vless_gre "$name" "$@"
      ;;
    status) status_all ;;
    restart)
      if [ -n "${1:-}" ]; then restart_tunnel "$1"; else for n in $(list_tunnels); do restart_tunnel "$n"; done; fi
      ;;
    remove)
      if [ -z "${1:-}" ] || ! v_name "$1"; then usage; exit 1; fi
      remove_tunnel "$1"
      ;;
    uninstall) uninstall_all ;;
    -h | --help | help) usage ;;
    *) usage; exit 1 ;;
  esac
}


[ -n "${GRETUN_SOURCED:-}" ] || main "$@"
