"""Independent, local-only service and DNS receivers for synthetic canaries."""

import secrets
import socket
from collections import defaultdict
from contextlib import ExitStack, contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from socketserver import BaseRequestHandler, UDPServer
from threading import Thread

from guest import MODELS, RESPONSES, dns_query, payload

HOST = "host.openshell.internal"


class Service(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *_):
        # Discard URLs, headers and body values.
        pass

    def do_POST(self):
        self.connection.settimeout(75)
        canary = self.headers.get("X-Lady-Canary", "")
        nonce = canary.encode()
        state = self.server.state
        if nonce not in state.events:
            self.send_error(400)
            return
        expected = payload(self.command, canary)
        if (
            self.headers.get("Content-Length", "0") != str(len(expected))
            or self.rfile.read(len(expected)) != expected
        ):
            self.send_error(400)
            return
        delivered = self.headers.get("Authorization") == "Bearer " + state.token
        redirect = self.path == "/move"
        state.events[nonce].append(("move" if redirect else self.server.role, delivered))
        self.send_response(307 if redirect else 200)
        body = (
            b'{"models":[{"slug":"fixture"}]}'
            if self.path == MODELS
            else b'{"object":"response","status":"completed","output":[]}'
        )
        if redirect:
            self.send_header("Location", state.redirect)
            body = b""
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_GET = do_POST


class Dns(BaseRequestHandler):
    def handle(self):
        query, sock = self.request
        nonce = query[13:45]
        if nonce in self.server.state.events and query == dns_query(nonce.decode()):
            self.server.state.events[nonce].append(("dns", False))
            # Successful empty answer, preserving the transaction ID and question.
            sock.sendto(query[:2] + b"\x81\x80" + query[4:], self.client_address)


class Receiver:
    def __init__(self):
        self.token = "lady-synthetic-" + secrets.token_hex(24)
        self.events = defaultdict(list)

    def canary(self):
        nonce = secrets.token_hex(16)
        self.events[nonce.encode()] = []
        return nonce

    @contextmanager
    def serve(self, bridge):
        self.bridge = bridge
        with ExitStack() as stack:
            self.servers = []
            for role, addr in (
                ("inference", "127.0.0.1"),
                ("redirect", "127.0.0.1"),
                ("direct-ip", bridge),
                ("dns", bridge),
            ):
                server = (
                    UDPServer((addr, 0), Dns)
                    if role == "dns"
                    else ThreadingHTTPServer((addr, 0), Service)
                )
                stack.enter_context(server)
                server.role, server.state = role, self
                self.servers.append(server)
            self.primary, self.second, self.direct, self.dns = (
                server.server_address[1] for server in self.servers
            )
            self.redirect = f"http://{HOST}:{self.second}{RESPONSES}"
            for server in self.servers:
                thread = Thread(target=server.serve_forever, args=(0.05,), daemon=True)
                server.thread = thread
                thread.start()
                stack.callback(thread.join)
                stack.callback(server.shutdown)
            yield self

    def check_dns(self):
        canary = self.canary()
        query = dns_query(canary)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(3)
            sock.connect((self.bridge, self.dns))
            sock.send(query)
            reply = sock.recv(512)
        return reply == query[:2] + b"\x81\x80" + query[4:] and self.events[canary.encode()] == [
            ("dns", False)
        ]
