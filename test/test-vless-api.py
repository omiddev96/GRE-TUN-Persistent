#!/usr/bin/env python3
"""Exercise the 3x-ui apply path with a loopback mock; no real panel contacted."""
import contextlib
import errno
import http.server
import json
import os
import pathlib
import pty
import select
import socket
import subprocess
import tempfile
import threading
import time

ROOT = pathlib.Path(__file__).resolve().parents[1]
with tempfile.TemporaryDirectory() as tmp:
    root = pathlib.Path(tmp)
    (root / "conf").mkdir()
    (root / "output").mkdir()
    (root / "conf" / "gre1.conf").write_text(
        "ROLE=2\nLOCAL_PUBLIC_IP=192.0.2.2\nREMOTE_PUBLIC_IP=192.0.2.1\n"
        "LOCAL_GRE_IP=127.0.0.2/30\nREMOTE_GRE_IP=127.0.0.1\n"
        "MTU=1390\nTTL=255\nWATCHDOG=1\n")
    # Simulated GRE interface; actual bind still uses loopback.
    (root / "ip").write_text("#!/bin/sh\nprintf '%s\\n' '[{\"ifname\":\"gre1\",\"addr_info\":[{\"local\":\"127.0.0.2\"}]}]'\n")
    (root / "ip").chmod(0o700)
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2",
                    "-subj", "/CN=gre.example.test", "-addext", "subjectAltName=DNS:gre.example.test",
                    "-keyout", str(root/"key.pem"), "-out", str(root/"cert.pem")],
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    with socket.socket() as sock:
        sock.bind(("127.0.0.2", 0))
        port = sock.getsockname()[1]
    entries = []
    calls = []

    class Mock(http.server.BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass
        def respond(self, obj):
            data = json.dumps({"success": True, "obj": obj}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
        def do_GET(self):
            assert self.headers["Authorization"] == "Bearer test-only-token"
            assert self.path == "/test/panel/api/inbounds/list"
            calls.append("list")
            self.respond(entries)
        def do_POST(self):
            assert self.headers["Authorization"] == "Bearer test-only-token"
            assert self.path == "/test/panel/api/inbounds/add"
            payload = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            assert payload["listen"] == "127.0.0.2"
            assert payload["port"] == port
            assert json.loads(payload["streamSettings"])["security"] == "tls"
            calls.append("add")
            entries.append(payload)
            self.respond(payload)

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Mock)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    env = dict(os.environ, GRETUN_CONF_DIR=str(root/"conf"),
               PATH=str(root)+os.pathsep+os.environ["PATH"])
    cmd = ["bash", str(ROOT/"gretun.sh"), "vless", "gre1", "--sni", "gre.example.test",
           "--cert", str(root/"cert.pem"), "--key", str(root/"key.pem"),
           "--port", str(port), "--out-dir", str(root/"output"), "--apply",
           "--panel-url", "http://127.0.0.1:%d/test/" % server.server_port]

    def run():
        pid, fd = pty.fork()
        if pid == 0:
            os.execvpe(cmd[0], cmd, env)
        buf = b""
        sent = False
        deadline = time.monotonic() + 30
        try:
            while time.monotonic() < deadline:
                if select.select([fd], [], [], 0.2)[0]:
                    try:
                        chunk = os.read(fd, 4096)
                    except OSError as exc:
                        if exc.errno == errno.EIO:
                            break
                        raise
                    if not chunk:
                        break
                    buf += chunk
                    if not sent and b"3x-ui API token" in buf:
                        os.write(fd, b"test-only-token\n")
                        sent = True
            else:
                os.kill(pid, 9)
                os.waitpid(pid, 0)
                raise AssertionError("CLI timed out")
            _, status = os.waitpid(pid, 0)
            return os.waitstatus_to_exitcode(status), buf.decode(errors="replace")
        finally:
            os.close(fd)

    try:
        rc, output = run()
        assert rc == 0, output
        assert calls == ["list", "add", "list"] and len(entries) == 1, (calls, output)
        assert "new 3x-ui inbound record verified" in output
        rc, output = run()
        assert rc != 0 and "already exists" in output, output
        assert calls == ["list", "add", "list", "list"] and len(entries) == 1
        print("PASS: mock panel create, readback and duplicate refusal")
    finally:
        server.shutdown()
        server.server_close()
