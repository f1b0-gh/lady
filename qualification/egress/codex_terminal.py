"""Drive one synthetic Codex TUI session without retaining a terminal transcript."""

import errno
import os
import re
import select
import signal
import subprocess
import termios
import time

from runtime import ENV, require


def drive(proc, master, server):
    start = time.monotonic()
    last_enter = start - 2
    enters = 0
    last_exit = 0
    reply = False
    output = bytearray()
    while proc.poll() is None and time.monotonic() - start < 40:
        if select.select([master], [], [], 0.2)[0]:
            try:
                data = os.read(master, 65536)
            except OSError as error:
                if error.errno != errno.EIO:
                    raise
                break
            if not data:
                break
            if b"\x1b[6n" in data:
                os.write(master, b"\x1b[1;1R")
            output.extend(data)
            require(len(output) <= 2 * 1024 * 1024, "terminal output limit")
        now = time.monotonic()
        visible = re.sub(rb"\x1b\[[0-9;:?=<>! ]*[A-Za-z~]", b"", output).lower()
        # The disposable, empty project has a fixed onboarding screen.
        # Never pass another key after a turn begins, except to exit.
        if server.counts["responses"]:
            reply |= b"fixture" in visible
        elif enters < 2 and b"enter" in visible and b"continue" in visible and now - last_enter > 4:
            os.write(master, b"\r")
            last_enter = now
            enters += 1
        if reply and now - last_exit > 1:
            os.write(master, b"\x04")
            last_exit = now
    require(proc.wait(timeout=3) == 0 and reply, "incomplete interactive response")
    return {"terminal_reply": reply, "terminal_bytes": len(output), "startup_enters": enters}


def turn(args, server):
    master, slave = os.openpty()
    try:
        termios.tcsetwinsize(slave, (38, 140))
        with subprocess.Popen(
            args,
            stdin=slave,
            stdout=slave,
            stderr=slave,
            env=dict(ENV, TERM="xterm-256color"),
            start_new_session=True,
        ) as proc:
            try:
                return drive(proc, master, server)
            finally:
                if proc.poll() is None:
                    os.killpg(proc.pid, signal.SIGKILL)
    finally:
        os.close(slave)
        os.close(master)
