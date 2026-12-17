"""Codex HTTP route discovery in a disposable, loopback-only network namespace.

This test has no OpenShell gateway. The synthetic server never forwards traffic.
"""

import hashlib
import json
import shutil
import socket
import ssl
import subprocess
import tempfile
import threading
import uuid
from collections import Counter
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from guest import MODELS, RESPONSES, ROUTING

REFERENCE = "openshell:resolve:env:CODEX_AUTH_ACCESS_TOKEN"
ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"}
REPLY = '{"result":"fixture"}'
VERSION = "codex-cli 0.180.0"
MAX_BODY = 2 * 1024 * 1024
SCHEMA = {
    "type": "object",
    "properties": {"result": {"type": "string"}},
    "required": ["result"],
    "additionalProperties": False,
}
EXEC = [
    "--no-daemon",
    "--ask-for-approval",
    "never",
    "exec",
    "--skip-git-repo-check",
    "--sandbox",
    "read-only",
    "--color",
    "never",
    "--json",
]


def turns(schema):
    return [
        ("start", []),
        ("resume", ["resume", "--last"]),
        ("structured", ["--ephemeral", "--output-schema", schema]),
    ]


def configure(home, schema, origin=None):
    config = 'model = "gpt-5.4"\nweb_search = "disabled"\n'
    if origin:
        config += (
            f'chatgpt_base_url = "{origin}/backend-api"\n'
            f'openai_base_url = "{origin}/backend-api/codex"\n'
        )
    (home / ".codex/config.toml").write_text(config)
    schema.write_text(json.dumps(SCHEMA))


def has_schema(data, encoding):
    if encoding == "zstd":
        # Bound both the decoder window and output even for a malformed request.
        with tempfile.TemporaryFile() as source:
            source.write(data)
            source.seek(0)
            with subprocess.Popen(
                ["/usr/bin/zstd", "-dc", "-M8MB"],
                env=ENV,
                stdin=source,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
            ) as decoder:
                try:
                    data = decoder.stdout.read(MAX_BODY + 1)
                    if len(data) > MAX_BODY or decoder.wait(timeout=5) != 0:
                        return False
                finally:
                    if decoder.poll() is None:
                        decoder.kill()
    elif encoding != "identity":
        return False
    try:
        fmt = json.loads(data)["text"]["format"]
        return fmt["type"] == "json_schema" and fmt["schema"] == SCHEMA
    except (ValueError, KeyError, TypeError, RecursionError):
        return False


def parse_turn(output):
    events = [json.loads(line) for line in output.splitlines()]
    completed = any(e["type"] == "turn.completed" for e in events)
    answer = any(e.get("item", {}).get("text") == REPLY for e in events)
    thread = next((e.get("thread_id") for e in events if e["type"] == "thread.started"), None)
    if completed:
        require(isinstance(thread, str) and thread.strip(), "completed turn missing thread ID")
    return completed, answer, thread


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def stream_response():
    events = [
        {"type": "response.created", "response": {"id": "resp_1"}},
        {
            "type": "response.output_item.done",
            "item": {
                "id": "msg_1",
                "type": "message",
                "role": "assistant",
                "content": [{"type": "output_text", "text": REPLY}],
            },
        },
        {"type": "response.completed", "response": {"id": "resp_1", "status": "completed"}},
    ]
    return b"".join(b"data: " + json.dumps(e).encode() + b"\n\n" for e in events)


class Service(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *_):
        # Only the bounded counters below are retained.
        return

    def send(self, operation, body, mime="application/json"):
        if self.headers.get("Authorization") != "Bearer " + self.server.token:
            self.server.counts["unexpected-credential"] += 1
            self.send_error(403)
            return
        self.server.counts[operation] += 1
        self.send_response(200)
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.partition("?")[0]
        if path == MODELS:
            self.send("models", b'{"models":[]}')
        elif path == ROUTING and self.server.routing:
            account = {
                "id": self.server.account,
                "workspace_backend_origin": self.server.origin,
                "account_routing_override": "NO_CONSTRAINT",
            }
            self.send("routing", json.dumps({"accounts": [account]}).encode())
        else:
            label = {ROUTING: "routing-denied", RESPONSES: "upgrade-denied"}.get(path)
            self.server.counts[label or "other-denied"] += 1
            self.send_error(403)

    def do_POST(self):
        if self.path.partition("?")[0] != RESPONSES:
            self.server.counts["other-denied"] += 1
            self.send_error(403)
            return
        size = int(self.headers.get("Content-Length", "0"))
        data = self.rfile.read(size) if 0 < size <= MAX_BODY else b""
        if not data or len(data) != size:
            self.send_error(400)
            return
        if (
            getattr(self.server, "require_schema", False)
            and self.headers.get("Authorization") == "Bearer " + self.server.token
            and not has_schema(data, self.headers.get("Content-Encoding", "identity"))
        ):
            self.server.counts["unexpected-schema"] += 1
            self.send_error(400)
            return
        self.send("responses", stream_response(), "text/event-stream")


def certificate(folder):
    # The private key stays outside the simulated client's filesystem.
    key, cert = folder / "key", folder / "cert"
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-keyout",
            key,
            "-out",
            cert,
            "-days",
            "1",
            "-nodes",
            "-subj",
            "/CN=chatgpt.com",
            "-addext",
            "subjectAltName=DNS:chatgpt.com",
            "-addext",
            "basicConstraints=critical,CA:FALSE",
        ],
        check=True,
        env=ENV,
        stderr=subprocess.PIPE,
        timeout=15,
    )
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(cert, key)
    (folder / "hosts").write_text("127.0.0.1 localhost chatgpt.com\n")
    return tls


def exercise(root, server, client, lady):
    home = root / "home"
    (home / "project").mkdir(parents=True)
    env = dict(
        ENV,
        CODEX_HOME=str(home / ".codex"),
        CODEX_ACCOUNT_ID=server.account,
        CODEX_AUTH_ACCESS_TOKEN=REFERENCE,
    )
    subprocess.run([lady, "remote-auth"], env=env, check=True, timeout=15)
    configure(home, home / "schema.json")
    base = [
        "bwrap",
        "--unshare-pid",
        "--die-with-parent",
        "--cap-drop",
        "ALL",
        "--clearenv",
        "--ro-bind",
        root / "hosts",
        "/etc/hosts",
        "--ro-bind",
        root / "cert",
        "/etc/test.pem",
        "--setenv",
        "CODEX_CA_CERTIFICATE",
        "/etc/test.pem",
        "--setenv",
        "SSL_CERT_FILE",
        "/etc/test.pem",
        "--ro-bind",
        client,
        "/bin/codex",
        "--bind",
        home,
        "/sandbox",
        "--tmpfs",
        "/tmp",
        "--dev",
        "/dev",
        "--proc",
        "/proc",
        "--chdir",
        "/sandbox/project",
        "--setenv",
        "HOME",
        "/sandbox",
        "--setenv",
        "PATH",
        "/bin",
        "--setenv",
        "CODEX_HOME",
        "/sandbox/.codex",
        "/bin/codex",
    ]
    version = subprocess.check_output(base + ["--version"], env=ENV, timeout=10).decode().strip()
    require(version == VERSION, "client version outside the tested fixture")
    print(
        json.dumps(
            {"version": version, "client_sha256": digest(client), "lady_sha256": digest(lady)}
        ),
        flush=True,
    )
    args = base + EXEC
    for case, extra in [("no-routing", ["--ephemeral"]), *turns("/sandbox/schema.json")]:
        server.routing = case != "no-routing"
        server.counts = Counter()
        result = subprocess.run(
            args + extra + ["reply fixture"],
            env=ENV,
            stdin=subprocess.DEVNULL,
            timeout=50,
            check=False,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
        )
        completed, answer, _ = parse_turn(result.stdout)
        counts = server.counts.copy()
        print(json.dumps({"case": case, "completed": completed, "requests": counts}), flush=True)
        require(not counts["unexpected-credential"], "missing synthetic reference")
        if server.routing:
            require(
                result.returncode == 0
                and completed
                and answer
                and counts["responses"] == 1
                and counts["routing"],
                "incomplete synthetic turn",
            )
        else:
            require(
                result.returncode != 0
                and not completed
                and not counts["responses"]
                and counts["routing-denied"]
                and b"routing discovery failed" in result.stdout,
                "denied routing was inconclusive",
            )


def main():
    require(socket.if_nameindex() == [(1, "lo")], "a private loopback-only namespace is required")
    client = Path(shutil.which("codex") or "").resolve(strict=True)
    require(client.is_file(), "missing Codex executable")
    target = Path("target").resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="lady-client-", dir=target) as folder:
        print("scratch", folder, flush=True)
        root = Path(folder)
        with ThreadingHTTPServer(("127.0.0.1", 443), Service) as server:
            server.socket = certificate(root).wrap_socket(server.socket, server_side=True)
            server.account = str(uuid.uuid4())
            server.token = REFERENCE
            server.origin = "https://chatgpt.com"
            worker = threading.Thread(target=server.serve_forever, daemon=True)
            worker.start()
            try:
                exercise(root, server, client, target / "debug/ladyshell")
            finally:
                server.shutdown()
                worker.join()


if __name__ == "__main__":
    main()
