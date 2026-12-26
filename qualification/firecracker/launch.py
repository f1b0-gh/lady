"""One private OpenShell 0.1.10 launch. Executed by the VM worker with -I."""

import json
import os
import re
import shlex
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
KEYS = {
    "HOME",
    "PATH",
    "TERM",
    "OPENSHELL_SANDBOX",
    "OPENSHELL_SANDBOX_ID",
    "OPENSHELL_LOG_LEVEL",
    "OPENSHELL_TELEMETRY_ENABLED",
    "OPENSHELL_VM_SANDBOX_BOOTSTRAP",
    "OPENSHELL_VM_INIT_MODE",
    "OPENSHELL_VM_SANDBOX_UID",
    "OPENSHELL_VM_SANDBOX_GID",
    "KRUN_INIT_PID1",
}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def arguments(settings, job, root, overlay, image, control):
    prep = not control
    args = [
        settings["qemu"],
        "-L",
        settings["firmware"],
        "-accel",
        "kvm",
        "-cpu",
        "host",
        "-smp",
        "1",
        "-m",
        "1024",
        "-no-user-config",
        "-nodefaults",
        "-display",
        "none",
        "-nic",
        "none",
        "-no-reboot",
        "-serial",
        "file:" + str(job / "console"),
        "-kernel",
        settings["kernel"],
        "-initrd",
        settings["initrd"],
        "-append",
        "console=ttyS0 quiet loglevel=0 panic=1 rdinit=/init lady_outer"
        + ("" if prep else " lady_control"),
    ]
    for path in (root, overlay, image):
        if path:
            args += [
                "-drive",
                f"file={path},if=virtio,format=raw,readonly="
                + ("off" if path == overlay else "on"),
            ]
    if control:
        args += [
            "-serial",
            f"unix:{job}/observer,server=on,wait=off",
            "-device",
            "virtio-serial-pci",
            "-chardev",
            f"socket,id=control,path={control},server=off,reconnect-ms=50",
            "-device",
            "virtserialport,chardev=control,name=openshell.control",
        ]
    return args


def main(root, overlay, image, control, *entries):
    settings = json.loads((HERE / "settings.json").read_text())
    env = {}
    for entry in entries:
        key, sep, value = entry.partition("=")
        require(key in KEYS and sep and key not in env, "unexpected VM metadata key " + key)
        env[key] = value
    require(env.pop("KRUN_INIT_PID1") == "1", "unexpected PID 1")
    prep = env.get("OPENSHELL_VM_INIT_MODE") == "image-prep"
    require(
        (prep and not image and not control)
        or (not prep and image and control and "OPENSHELL_VM_INIT_MODE" not in env),
        "unexpected disk or socket selection",
    )
    require(
        all(
            Path(p).resolve().is_relative_to(HERE / "gateway/vm") and "," not in p
            for p in (root, overlay, image)
            if p
        ),
        "unexpected driver path",
    )
    name = "prep" if prep else env["OPENSHELL_SANDBOX_ID"]
    require(name.isascii() and name.replace("-", "").isalnum(), "unexpected sandbox ID")
    if control:
        require(
            re.fullmatch(rf"/tmp/os-{os.geteuid()}-[a-f0-9]{{32}}/{name}/control[.]sock", control)
            and Path(control).resolve() == Path(control),
            "wrong control socket",
        )
        for parent in list(Path(control).parents)[:2]:
            info = parent.stat()
            require(
                info.st_uid == os.geteuid() and info.st_mode & 0o077 == 0,
                "insecure control socket tree",
            )
        print("Control path", control, flush=True)
    if not prep:
        require(
            (HERE / "prep/console").read_text().endswith("EXITED\n"),
            "image preparation did not complete",
        )
    job = HERE / name
    job.mkdir(mode=0o700)
    exports = job / "env"
    exports.write_text("".join(f"export {k}={shlex.quote(v)}\n" for k, v in env.items()))
    target = "/upper/srv/openshell-env.sh"
    for operation in ["mkdir /upper", "mkdir /upper/srv", f"write {exports} {target}"]:
        subprocess.run(
            ["debugfs", "-w", "-R", operation, overlay], check=True, timeout=5, capture_output=True
        )
    require(
        subprocess.check_output(
            ["debugfs", "-R", f"cat {target}", overlay], stderr=subprocess.PIPE, timeout=5
        )
        == exports.read_bytes(),
        "overlay did not accept boot metadata",
    )
    args = arguments(settings, job, root, overlay, image, control)
    (job / "launch.json").write_text(
        json.dumps(
            {
                "args": args,
                "pid": os.getpid(),
                "control": control,
                "root": root,
                "overlay": overlay,
                "image": image,
            }
        )
    )
    os.execv(args[0], args)


if __name__ == "__main__":
    main(*sys.argv[1:])
