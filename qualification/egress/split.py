"""Run Lady's ignored publication tests with a local, disposable two-sandbox fixture."""

import argparse
import json
import os
import secrets
import shutil
import subprocess
import tarfile
import tempfile
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace

from runtime import DOCKER, ENV, Run, docker, preflight, require


def owner(entry):
    entry.uid = entry.gid = 10001 if entry.name.startswith(("sandbox", "tmp")) else 0
    entry.uname = entry.gname = ""
    return entry


def prepare(tmp):
    root = tmp / "root"
    libs = root / "usr/lib/x86_64-linux-gnu"
    for folder in (
        "bin",
        "usr/local/bin",
        "etc",
        libs,
        "tmp",
        "nix/store",
        "sandbox/workspace/project",
        "sandbox/.codex",
    ):
        (root / folder).mkdir(parents=True, exist_ok=True)
    for name in ("ld-linux-x86-64.so.2", "libc.so.6", "libm.so.6", "libgcc_s.so.1"):
        shutil.copy(Path("/lib/x86_64-linux-gnu") / name, libs)
    (root / "lib64").symlink_to("usr/lib/x86_64-linux-gnu")
    (root / "lib").symlink_to("usr/lib")
    shutil.copy("/usr/bin/busybox", root / "bin/busybox")
    for tool in ("sh", "sleep", "rm", "tar", "grep"):
        (root / "bin" / tool).symlink_to("busybox")
    shutil.copy("target/debug/ladyshell", root / "usr/local/bin/ladyshell")
    (root / "etc/passwd").write_text(
        "root:x:0:0:root:/root:/bin/sh\nsandbox:x:10001:10001:sandbox:/sandbox:/bin/sh\n"
    )
    (root / "etc/group").write_text("root:x:0:\nsandbox:x:10001:\n")
    with tarfile.open(tmp / "layer.tar", "w") as archive:
        for path in root.iterdir():
            archive.add(path, path.name, filter=owner)


@contextmanager
def image(tmp):
    prepare(tmp)
    name = "lady-verifier-test-" + secrets.token_hex(12)
    ident = docker(
        "image",
        "import",
        "--change",
        "USER 10001:10001",
        "--change",
        "WORKDIR /sandbox/workspace/project",
        "--change",
        "CMD /bin/sh",
        "--change",
        "ENV PATH=/usr/local/bin:/bin",
        tmp / "layer.tar",
        name,
    )
    try:
        print(json.dumps({"tag": name, "image": ident}), flush=True)
        yield ident
    finally:
        require(
            docker("image", "inspect", "--format", "{{.Id}}", name) == ident, "image owner changed"
        )
        docker("image", "rm", name)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--paired-only", action="store_true")
    group.add_argument("--temporal-only", action="store_true")
    args = parser.parse_args()
    vm = os.environ.get("LADYSHELL_TEST_VM", "")
    require(vm or not args.paired_only, "paired checks require LADYSHELL_TEST_VM")
    cases = [] if args.paired_only else ["live_"]
    if args.temporal_only:
        cases = ["live_temporal_private_check"]
    elif vm:
        cases.append("paired_appliance_publication_gate")
    versions, _ = preflight()
    print(json.dumps(versions), flush=True)
    target = Path("target").resolve()
    artifacts = subprocess.check_output(
        [
            "cargo",
            "test",
            "--workspace",
            "--locked",
            "--all-features",
            "--no-run",
            "--test",
            "publication_checks",
            "--message-format=json",
        ],
        text=True,
        env=dict(os.environ, CARGO_TARGET_DIR=str(target)),
    )
    (binary,) = [
        item["executable"]
        for item in map(json.loads, artifacts.splitlines())
        if item.get("executable") and item["target"]["name"] == "publication_checks"
    ]
    with tempfile.TemporaryDirectory(prefix="frozen-", dir=target) as folder:
        print("scratch", folder, flush=True)
        root = Path(folder)
        fixture = Run(root, SimpleNamespace(token=secrets.token_hex(32)))
        with image(root) as ident, fixture.provider() as profile:
            subprocess.run(
                [binary, *cases, "--ignored", "--nocapture", "--test-threads=1"],
                env=dict(
                    ENV,
                    LADYSHELL_TEST_IMAGE=ident,
                    LADYSHELL_TEST_VM=vm,
                    LADYSHELL_TEST_GATEWAY="openshell",
                    LADYSHELL_TEST_PROVIDER=profile["id"],
                    DOCKER_HOST=DOCKER[2],
                ),
                check=True,
            )


if __name__ == "__main__":
    main()
