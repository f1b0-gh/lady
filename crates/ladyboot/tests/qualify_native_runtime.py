"""Resolve the declared program runtime inside the assembled Ladyboot filesystem."""

import argparse
import json
from pathlib import Path, PurePosixPath
import re
import subprocess


def guest_path(value):
    if not isinstance(value, str) or not re.fullmatch(r"/[A-Za-z0-9._/+@=-]+", value):
        raise ValueError("expected an absolute guest path without separators for loader options")
    path = PurePosixPath(value)
    if path.root != "/" or ".." in path.parts or path.as_posix() != value:
        raise ValueError("expected a canonical guest path")
    return value


def read_contract(source):
    entries = json.loads(source.read_text())
    if not isinstance(entries, list) or not 1 <= len(entries) <= 128:
        raise ValueError("expected 1 to 128 native program contracts")
    for entry in entries:
        required = {"program", "interpreter", "library_paths"}
        if not isinstance(entry, dict) or set(entry) - {"invocation"} != required:
            raise ValueError("each program requires its interpreter and library paths")
        invocation = entry.get("invocation", "loader")
        if invocation not in ("loader", "direct"):
            raise ValueError("invocation must be loader or direct")
        paths = entry["library_paths"]
        if not isinstance(paths, list) or len(paths) > 32:
            raise ValueError("expected at most 32 library search directories")
        yield (guest_path(entry["program"]), guest_path(entry["interpreter"]),
               [guest_path(path) for path in paths], invocation)


def guest_root(rootfs):
    root = rootfs.resolve(strict=True)
    if root == Path("/") or not root.is_dir():
        raise ValueError("select the assembled guest root filesystem")
    return root


def qualify(rootfs, bwrap, contract):
    root = guest_root(rootfs)
    sandbox = bwrap.resolve(strict=True)
    base = [sandbox, "--unshare-all", "--die-with-parent", "--clearenv", "--ro-bind", root, "/", "--chdir", "/"]
    programs = []
    for program, interpreter, paths, invocation in read_contract(contract):
        search_path = ":".join(paths)
        if invocation == "direct":
            command = base + ["--setenv", "LD_TRACE_LOADED_OBJECTS", "1"]
            if paths:
                command += ["--setenv", "LD_LIBRARY_PATH", search_path]
            command += ["--", program]
            boundary = f"direct start through {interpreter}"
        else:
            command = base + ["--", interpreter, "--inhibit-cache", "--library-path", search_path, "--list", program]
            boundary = "guest loader"
        result = subprocess.run(
            command,
            stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30,
        )
        if result.returncode or "=> not found" in result.stdout:
            details = (result.stderr or result.stdout).strip()
            raise ValueError(f"{program}: {boundary} failed ({result.returncode}): {details[:2048]}")
        if invocation == "direct" and interpreter not in re.findall(r"^\s*(/\S+) \(", result.stdout, re.MULTILINE):
            raise ValueError(f"{program}: direct start did not report the declared interpreter {interpreter}")
        libraries = dict(re.findall(r"^\s*(\S+) => (/\S+) \(", result.stdout, re.MULTILINE))
        if not libraries:
            raise ValueError(f"{program}: guest loader returned no shared dependencies")
        programs.append({"program": program, "interpreter": interpreter,
                         "library_paths": paths, "invocation": invocation, "libraries": libraries})
    return {"programs": programs}


def qualify_service_units(rootfs, analyze, units):
    root = guest_root(rootfs)
    if not units or any(not re.fullmatch(r"[A-Za-z0-9._@-]+\.service", name) for name in units):
        raise ValueError("provide installed systemd service unit names")
    result = subprocess.run(
        [analyze.resolve(strict=True), "--root=" + str(root), "--man=no", "--recursive-errors=no",
         "verify", *units],
        stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60,
    )
    if result.returncode:
        raise ValueError(f"guest systemd service verification failed: {result.stderr.strip()[:4096]}")
    return {"units": units}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("rootfs", "bwrap", "contract"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    try:
        print(json.dumps(qualify(args.rootfs, args.bwrap, args.contract), indent=2, sort_keys=True))
    except (OSError, ValueError, subprocess.TimeoutExpired) as error:
        parser.exit(1, f"{error}\n")


if __name__ == "__main__":
    main()
