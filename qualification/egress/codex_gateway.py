"""Private mTLS gateway for the Codex integration fixture."""

import json
import re
import secrets
import socket
import ssl
import subprocess
import time
from collections import Counter
from contextlib import contextmanager

from client import digest
from receiver import HOST
from runtime import ENV, command, document, require, write_file


def certificates(folder, home):
    # generate-certs also writes a CLI registration directory below HOME.
    command(
        "openshell-gateway",
        "generate-certs",
        "--output-dir",
        folder,
        "--server-san",
        HOST,
        env={"HOME": str(home), "PATH": "/usr/bin:/bin"},
    )


def receiver_tls(folder):
    certificates(folder, folder / "bootstrap")
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(folder / "server/tls.crt", folder / "server/tls.key")
    return tls


def gateway_summary(path):
    # A raw gateway log can contain profiles, identities and query data.
    metrics = Counter()
    with path.open(errors="replace") as stream:
        for line in stream:
            operation = re.search(
                r"rpc.method=\"(CreateSandbox|DeleteSandbox|PushSandboxLogs|GetSandbox|GetSandboxPolicy)\"",
                line,
            )
            if operation:
                outcome = "error" if 'otel.status_code="ERROR"' in line else "response"
                # Preserve ordering relative to the first successful deletion log
                # without retaining timestamps, query arguments or sandbox IDs.
                if outcome == "error" and metrics["DeleteSandbox-response"]:
                    outcome = "error-after-delete"
                metrics[operation[1] + "-" + outcome] += 1
            if "Shutdown signal received" in line:
                metrics["shutdown"] += 1
    return metrics


@contextmanager
def gateway(folder, output):
    name = "lady-" + secrets.token_hex(4)
    home = folder / "private"
    mtls = home / "pki"
    server, key = mtls / "server/tls.crt", mtls / "server/tls.key"
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    endpoint = f"https://127.0.0.1:{port}"
    config = folder / "fixture.toml"
    config.write_text(f'''
[openshell]
version = 2
[openshell.gateway]
guest_tls_ca = {json.dumps(str(mtls / "ca.crt"))}
[openshell.supervisor.network]
additional_ca_bundle = {json.dumps(str(folder / "destination/ca.crt"))}
[openshell.drivers.docker]
socket_path = "/var/run/docker.sock"
grpc_endpoint = "{endpoint}"
supervisor_network_mode = "host"
host_gateway_ip = "127.0.0.1"
image_pull_policy = "never"
''')
    before = ENV.copy()
    ENV.clear()
    ENV.update(HOME=str(home), PATH="/usr/sbin:/usr/bin:/sbin:/bin", LC_ALL="C")
    try:
        certificates(mtls, home)
        ENV["OPENSHELL_LOCAL_TLS_DIR"] = str(mtls)
        args = [
            "openshell-gateway",
            "--name",
            name,
            "--config",
            str(config),
            "--compute-driver",
            "docker",
            "--bind-address",
            "127.0.0.1",
            "--port",
            str(port),
            "--tls-cert",
            str(server),
            "--tls-key",
            str(key),
            "--tls-client-ca",
            str(mtls / "ca.crt"),
        ]
        with (
            (folder / "gateway.log").open("w") as log,
            subprocess.Popen(
                args, env=ENV, stdin=subprocess.DEVNULL, stdout=log, stderr=log
            ) as process,
        ):
            try:
                deadline = time.monotonic() + 45
                while time.monotonic() < deadline:
                    require(process.poll() is None, "test gateway failed to start")
                    try:
                        with socket.create_connection(("127.0.0.1", port), timeout=1):
                            break
                    except OSError:
                        time.sleep(0.1)
                else:
                    raise RuntimeError("test gateway did not become ready")
                command(
                    "openshell",
                    "gateway",
                    "add",
                    endpoint,
                    "--local",
                    "--name",
                    "openshell",
                )
                info = document("gateway", "info")
                require(
                    info["server"] == endpoint and info["status"] == "healthy",
                    "wrong gateway",
                )
                write_file(
                    output / "gateway.json",
                    {
                        "name": name,
                        "port": port,
                        "pid": process.pid,
                        "destination_ca_sha256": digest(folder / "destination/ca.crt"),
                        "gateway_ca_sha256": digest(mtls / "ca.crt"),
                    },
                )
                yield info
            finally:
                if process.poll() is None:
                    process.terminate()
                    try:
                        process.wait(15)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait(10)
                write_file(output / "gateway-events.json", gateway_summary(folder / "gateway.log"))
    finally:
        ENV.clear()
        ENV.update(before)
