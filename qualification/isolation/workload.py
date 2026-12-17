"""Fixed host checks and event projection, shared by every backend."""

import base64
import hashlib
import re
import secrets
import time

from firecracker import read_line
from image import HERE, require

PATCHES = {"add": "mov $40,%edi; add $2,%edi", "off-by-one": "mov $41,%edi"}


def export(patch, *, compiler=False):
    if compiler:
        source = (HERE / "scale/aggregate.c").read_bytes()
        if patch == "off-by-one":
            return source.replace(b"(key / 32)", b"((key + 1) / 32)")
        require(patch == "add", "unknown patch")
        return source
    return f".global _start\n_start: mov $60,%eax; {PATCHES[patch]}; syscall\n".encode()


def millis(start):
    return round((time.monotonic() - start) * 1000, 3)


class Workload:
    def __init__(self, *, compiler=False):
        self.compiler = compiler
        self.seen = set()
        self.previous = (secrets.token_hex(16), secrets.token_hex(32))

    def verify(self, reader, send, patch, start, cut="complete", recovered=False):
        job = self.session(reader, send, patch, start, cut, recovered)
        next(job)  # authorized
        next(job)  # installed
        return next(job)

    def session(self, reader, send, patch, start, cut="complete", recovered=False):
        ready = read_line(reader)
        require(re.fullmatch(r"READY [0-9a-f]{32}", ready), "missing nonce")
        require(ready not in self.seen, "repeated guest entropy")
        self.seen.add(ready)
        generation, capability = secrets.token_hex(16), secrets.token_hex(32)
        row = {
            "patch": patch,
            "generation": generation,
            "nonce": ready.split()[1],
            "ready_ms": millis(start),
            "cut": cut,
            "events": ["READY"],
        }

        if self.compiler:
            probe = read_line(reader).split()
            require(
                len(probe) == 5
                and probe[:4] == ["PROBE", "ipc-ok", "landlock-denied", "truncate-denied"],
                "missing enforcement observation",
            )
            require(probe[4] in ("denied", "unreachable"), "direct TCP denial not observed")
            row["probes"] = probe[1:]

        def exchange(request, expected):
            send((request + "\n").encode())
            reply = read_line(reader)
            require(reply == expected, f"expected {expected.split()[0]}, got {reply[:80]}")
            row["events"].append(expected.split()[0])

        grant = generation + " " + capability
        exchange(grant, "LOCKED")
        old_generation, old_token = self.previous
        exchange(old_generation + " " + capability, "REFUSED")
        exchange(generation + " " + old_token, "REFUSED")
        self.previous = (generation, capability)
        exchange(grant, "INPUT")
        yield row
        source = export(patch, compiler=self.compiler)
        operation = hashlib.sha256(source).hexdigest()
        task = time.monotonic()
        exchange(operation + " " + base64.b64encode(source).decode(), "SOURCE " + operation)
        yield operation
        send(b"check\n")
        response = read_line(reader)
        fields = response.split()
        event = "HIT" if recovered else "BUILT"
        require(
            len(fields) == 4
            and fields[0] == event
            and fields[1] == operation
            and re.fullmatch("[0-9a-f]{64}", fields[2]),
            "invalid build result",
        )
        code = int(fields[3])
        require(code == {"add": 42, "off-by-one": 41}[patch], "unexpected test exit")
        row["result"] = {
            "export": operation,
            "binary": fields[2],
            "exit": code,
            "passed": code == 42,
        }
        row["events"].append(event)
        row["work_ms"] = millis(task)
        if cut == "before":
            yield row
            return
        if not recovered:
            exchange("persist", "STORED")
        if cut == "after":
            yield row
            return
        exchange("reply", "ACK " + " ".join(fields[1:]))
        if cut == "lost":
            row["events"][-1] = "ACK_DISCARDED"
        yield row
