#!/usr/bin/env bash
# Offline generator tests; no root, no production panel, no network changes.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
export GRETUN_CONF_DIR="$TMP/conf"
mkdir -p "$GRETUN_CONF_DIR" "$TMP/out"
cat > "$GRETUN_CONF_DIR/gre1.conf" <<'EOF'
ROLE=2
LOCAL_PUBLIC_IP=192.0.2.2
REMOTE_PUBLIC_IP=192.0.2.1
LOCAL_GRE_IP=10.10.10.2/30
REMOTE_GRE_IP=10.10.10.1
MTU=1390
TTL=255
WATCHDOG=1
EOF
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj '/CN=gre.example.test' \
  -addext 'subjectAltName=DNS:gre.example.test' -keyout "$TMP/key.pem" \
  -out "$TMP/cert.pem" >/dev/null 2>&1
run() { bash "$ROOT/gretun.sh" vless gre1 "$@"; }
run --sni gre.example.test --cert "$TMP/cert.pem" --key "$TMP/key.pem" --out-dir "$TMP/out"
python3 - "$TMP/out" <<'PY'
import os, json, glob, urllib.parse, sys
p=glob.glob(sys.argv[1]+'/*')[0]
i=json.load(open(p+'/3xui-inbound.json'))
o=json.load(open(p+'/iran-outbound.json'))
s=json.loads(i['settings'])
t=json.loads(i['streamSettings'])
assert i['listen']=='10.10.10.2'
assert t['network']=='tcp' and t['security']=='tls'
assert o['settings']['vnext'][0]['address']=='10.10.10.2'
assert s['clients'][0]['id']==o['settings']['vnext'][0]['users'][0]['id']
assert o['streamSettings']['tlsSettings']=={'serverName':'gre.example.test','allowInsecure':False}
assert os.stat(p).st_mode & 0o777==0o700
assert all(os.stat(f).st_mode & 0o777==0o600 for f in glob.glob(p+'/*'))
uri=urllib.parse.urlsplit(open(p+'/iran-vless-uri.txt').read().strip())
assert uri.hostname=='10.10.10.2' and uri.port==24443
assert uri.username==s['clients'][0]['id']
assert len(glob.glob(sys.argv[1]+'/*')) == 1
print('PASS: inbound/outbound/URI consistency, TLS, private file permissions')
PY
if run --sni wrong.example.test --cert "$TMP/cert.pem" --key "$TMP/key.pem" --out-dir "$TMP/out"; then exit 1; fi
if run --port 0 --sni gre.example.test; then exit 1; fi
if run --check --sni gre.example.test; then exit 1; fi
if run --panel-url http://127.0.0.1 --sni gre.example.test; then exit 1; fi
sed -i 's/^ROLE=2/ROLE=1/' "$GRETUN_CONF_DIR/gre1.conf"
if run --sni gre.example.test --cert "$TMP/cert.pem" --key "$TMP/key.pem"; then exit 1; fi
echo 'PASS: wrong hostname, invalid port, wrong role, accidental apply refused'
bash "$ROOT/gretun.sh" --help | grep -F 'vless NAME' >/dev/null
echo 'PASS: CLI help'
