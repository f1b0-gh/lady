"""Prepare a host-selected check in the single-use offline Firecracker image."""

import argparse
import json
import os
import shutil
import signal
import tempfile
from pathlib import Path

from image import digest, require
from nested import prepare


def artifact(path):
    return {"path": str(path.resolve(strict=True)), "sha256": digest(path)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qemu", type=Path, required=True)
    parser.add_argument("--firmware", type=Path, required=True)
    parser.add_argument("--inputs", type=Path, required=True)
    parser.add_argument("--kernel-deb", type=Path, required=True)
    parser.add_argument(
        "--verifier",
        type=Path,
        default=Path(__file__).with_name("verify.sh"),
        help="trusted guest executable to install as /bin/verify (default: aggregate C test)",
    )
    parser.add_argument(
        "--tool",
        type=Path,
        action="append",
        default=[],
        help="additional trusted guest executable to install by basename in /bin (repeatable)",
    )
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    require(os.getuid() != 0 and not args.output.exists(), "use non-root and new output")
    target = Path("target").resolve()
    target.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="build-verifier-", dir=target) as tmp:
        print("scratch", tmp, flush=True)
        kernel, initrd, _ = prepare(Path(tmp), args, verifier=args.verifier)
        print("verifier_sha256", digest(Path(tmp) / "root/bin/verify"), flush=True)
        for tool in args.tool:
            print("tool_sha256", tool.name, digest(Path(tmp) / "root/bin" / tool.name), flush=True)
        require(initrd.stat().st_size <= 192 * 1024 * 1024, "appliance exceeds 192 MiB")
        args.output.mkdir(mode=0o700)
        manifest = {"schema_version": 2, "qemu": artifact(args.qemu)}
        manifest["bios"] = artifact(args.firmware / "bios-256k.bin")
        manifest["linuxboot"] = artifact(args.firmware / "linuxboot_dma.bin")
        manifest["vapic"] = artifact(args.firmware / "kvmvapic.bin")
        for name, source in [("kernel", kernel), ("initrd", initrd)]:
            path = args.output / name
            shutil.copyfile(source, path)
            manifest[name] = artifact(path)
        with (args.output / "vm.json").open("x") as stream:
            json.dump(manifest, stream, indent=2)
        print(json.dumps(manifest), flush=True)
        print("manifest_sha256", digest(args.output / "vm.json"), flush=True)


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    main()
