"""Line protocol for the ignored publication Driver test. No external exports."""

import argparse
import hashlib
import json
import signal
import sys
import tempfile
from contextlib import closing
from pathlib import Path

from firecracker import BOOT, MACHINE, Firecracker, LocalAPI, prepare, read_line
from image import PIN, build, digest, require
from workload import PATCHES, Workload


def configuration(vm):
    with closing(LocalAPI(str(vm.folder / "api"), timeout=15)) as api:
        api.request("GET", "/vm/config")
        response = api.getresponse()
        require(response.status == 200, "missing VM configuration")
        observed = json.loads(response.read(16384))
    require(
        observed["network-interfaces"] == observed["pmem"] == observed["device-passthrough"] == []
        and observed["mmds-config"] is None
        and observed["vsock"] == {"guest_cid": 3, "uds_path": "channel"}
        and all(observed["machine-config"][k] == v for k, v in MACHINE.items()),
        "unexpected VM devices",
    )
    require(
        observed["boot-source"]
        == {"kernel_image_path": str(vm.work / "vmlinux"), "initrd_path": None, "boot_args": BOOT},
        "unexpected kernel",
    )
    drives = observed["drives"]
    drives.sort(key=lambda drive: drive["drive_id"])
    require(len(drives) == 2 and vm.drive.stat().st_size == 8 * 1024 * 1024, "private disk")
    for drive, name, path in zip(drives, ("root", "work"), (vm.work / "root.ext4", vm.drive)):
        require(
            drive["drive_id"] == name
            and drive["path_on_host"] == str(path)
            and drive["is_root_device"] == drive["is_read_only"] == (name == "root"),
            "unexpected drive",
        )
    tasks = list(Path(f"/proc/{vm.proc.pid}/task").glob("*/status"))
    require(
        tasks and all("Seccomp:\t2\n" in path.read_text() for path in tasks), "VMM lacks seccomp"
    )
    normalized = json.dumps(observed, sort_keys=True).replace(str(vm.work) + "/", "")
    return hashlib.sha256(normalized.encode()).hexdigest()


def emit(event, **fields):
    print(json.dumps(dict(event=event, **fields)), flush=True)


def serve(vm, fixture):
    with vm.run(), vm.connect() as (reader, send):
        job = Workload().session(reader, send, fixture, vm.started)
        generation = next(job)["generation"]
        config = configuration(vm)
        emit(
            "ready",
            generation=generation,
            vmm_sha256=PIN["firecracker"],
            kernel_sha256=PIN["vmlinux"],
            root_sha256=digest(vm.work / "root.ext4"),
            guest_sha256=digest(vm.work / "root/bin/guest"),
            config_sha256=config,
            nic=False,
            providers=0,
            seccomp=True,
            jailer=False,
            landlock=True,
            vcpus=1,
            memory_mib=128,
            process_limit=32,
            disk_mib=8,
        )
        operation = None
        checked = False
        for _ in range(8):
            request = read_line(sys.stdin)
            if request == "delete":
                return
            require(configuration(vm) == config, "VM configuration changed")
            if request == "install" and operation is None:
                operation = next(job)
                emit("inventory", sha256=operation)
            elif request == "inventory" and operation:
                send(b"inventory\n")
                require(read_line(reader) == "SOURCE " + operation, "changed inventory")
                emit("inventory", sha256=operation)
            elif request == "check" and operation and not checked:
                result = next(job)["result"]
                checked = True
                emit(
                    "checked",
                    binary_sha256=result["binary"],
                    exit=result["exit"],
                    passed=result["passed"],
                )
            else:
                raise ValueError("invalid test sequence")
        raise ValueError("too many requests")


def interrupted(*_):
    raise InterruptedError("publication test interrupted")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inputs", type=Path, required=True)
    parser.add_argument("--fixture", choices=PATCHES, required=True)
    args = parser.parse_args()
    signal.signal(signal.SIGTERM, interrupted)
    with tempfile.TemporaryDirectory(prefix="lady-vm-publication-", dir="/tmp") as name:
        print("Scratch", name, file=sys.stderr, flush=True)
        work = Path(name)
        build(work)
        prepare(work, args.inputs)
        serve(Firecracker(work, "publication"), args.fixture)
    require(not work.exists(), "publication cleanup")
    emit("deleted")
