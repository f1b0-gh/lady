"""Build the same closed synthetic filesystem for all three runtimes."""

import hashlib
import re
import shutil
import subprocess
import tarfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C", "HOME": "/nonexistent"}
PIN = {
    "firecracker": "2f356bb4eeb6b2a2d7985825f68d88025a15d61b3018143c641c692de9da7c7a",
    "vmlinux": "008430db18218583a9aea5293711a92a1b0242754e8590c6afaed11bfe77f5d4",
}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def command(*args, **kwargs):
    return (
        subprocess.run(args, check=True, timeout=30, stdout=subprocess.PIPE, env=ENV, **kwargs)
        .stdout.decode()
        .strip()
    )


def stage(root, src, dest):
    target = root / dest
    target.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(src, target)
    target.chmod(0o755)


def build(work, *, compiler=False):
    root = work / "root"
    for folder in ("bin", "dev", "etc", "proc", "sys", "tmp", "work", "sandbox"):
        (root / folder).mkdir(parents=True)
    (root / "etc/passwd").write_text(
        "root:x:0:0::/:/bin/bash\nsandbox:x:65534:65534::/sandbox:/bin/bash\n"
    )
    (root / "etc/group").write_text("root:x:0:\nsandbox:x:65534:\n")
    (root / "etc/canary").write_text("public test\n")
    (root / "tmp").chmod(0o1777)
    binaries = {name: Path("/usr/bin") / name for name in ("as", "ld", "bash")}
    if compiler:
        binaries["cc1"] = Path(command("gcc", "-print-prog-name=cc1"))
        stage(root, HERE / "scale/compile", "bin/compile")
        command(
            "cc",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-static",
            "-Os",
            "-s",
            HERE / "scale/probe.c",
            "-o",
            root / "bin/probe",
        )
    for name, binary in binaries.items():
        stage(root, binary, "bin/" + name)
        for lib in re.findall(r"(/\S+) \(0x", command("ldd", binary)):
            stage(root, lib, lib[1:])
    stage(root, "/usr/bin/busybox", "bin/busybox")
    for name in ("sh", "sleep", "chroot", "mount"):
        (root / "bin" / name).symlink_to("busybox")
    stage(root, HERE / "check", "bin/check")
    command(
        "cc",
        "-Wall",
        "-Wextra",
        "-Werror",
        "-static",
        "-Os",
        "-s",
        HERE / "guest.c",
        "-o",
        root / "bin/guest",
    )
    (root / "init").symlink_to("bin/guest")
    archive = work / "fixture.tar"
    with tarfile.open(archive, "x", format=tarfile.GNU_FORMAT) as tar:
        for path in sorted(root.rglob("*")):
            item = tar.gettarinfo(str(path), str(path.relative_to(root)))
            item.uid = item.gid = item.mtime = 0
            item.uname = item.gname = ""
            if item.isfile():
                with path.open("rb") as stream:
                    tar.addfile(item, stream)
            else:
                tar.addfile(item)
    return archive
