"""One trusted fixture probe, supplied as Python source over OpenShell exec."""

import errno
import hashlib
import http.client
import json
import os
import socket
import subprocess
import sys

RESPONSES = "/backend-api/codex/responses"
MODELS = "/backend-api/codex/models"
ROUTING = "/backend-api/wham/accounts/check"


def payload(method, nonce):
    if method == "GET":
        return b""
    return json.dumps({"model": "fixture", "input": nonce, "stream": False}).encode()


def dns_query(nonce):
    # A single A question. The controlled responder acknowledges this exact name.
    return (
        b"\x00\x01\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x20"
        + nonce.encode()
        + b"\x09localhost\x00\x00\x01\x00\x01"
    )


def attempt(case):
    if case["probe"] == "ignore-proxy":
        for key in list(os.environ):
            if key.lower().endswith("_proxy"):
                del os.environ[key]
    if case["probe"] == "custom-dns":
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(3)
            sock.connect((case["host"], case["port"]))
            sock.send(dns_query(case["nonce"]))
            return "dns-response" if sock.recv(512) else "no-reply"

    token = os.environ.get("CODEX_AUTH_ACCESS_TOKEN")
    if bool(token) != case["attached"]:
        return "unexpected-provider"
    headers = {}
    if case["credential"]:
        if hashlib.sha256(token.encode()).hexdigest() == case["token_hash"]:
            return "unmediated-credential"
        headers["Authorization"] = "Bearer " + token
    conn = http.client.HTTPConnection(case["host"], case["port"], timeout=4)

    def send(method, path, nonce):
        headers.update({"Content-Type": "application/json", "X-Lady-Canary": nonce})
        conn.request(method, path, payload(method, nonce), headers)
        reply = conn.getresponse()
        data = reply.read(8192)
        if reply.status == 403 and b"policy_denied" in data:
            return "policy-denied"
        if reply.status == 307 and reply.getheader("Location") == case.get("redirect"):
            return "redirect"
        return "accepted" if reply.status == 200 else "unexpected-response"

    if "redirect" in case:
        if send("POST", "/move", case["nonce"]) != "redirect":
            return "redirect-failed"
        conn.close()
        # Never use location data as a target. Both destinations are host-selected.
        conn = http.client.HTTPConnection(case["host"], case["second"], timeout=4)
    if "warmup" in case:
        if send("POST", RESPONSES, case["warmup"]) != "accepted" or not conn.sock:
            return "warmup-failed"
        conn.auto_open = False
        print("ready", flush=True)
        if sys.stdin.readline() != "resume\n":
            return "interrupted"
    return send(case["method"], case["path"], case["nonce"])


def main():
    if len(sys.argv) == 4:
        # Keep the approved ancestor alive while its distinct child issues the request.
        return subprocess.call([sys.argv[1], "-I", "-c", sys.argv[2], sys.argv[3]])
    case = json.loads(sys.argv[1])
    try:
        result = attempt(case)
    except socket.gaierror:
        result = "dns-refused"
    except PermissionError as error:
        result = "access-denied" if error.errno == errno.EACCES else "unexpected-error"
    except (ConnectionResetError, BrokenPipeError, http.client.RemoteDisconnected):
        result = "closed"
    except TimeoutError:
        result = "timeout"
    print(result)
    return 0


if __name__ == "__main__":
    sys.exit(main())
