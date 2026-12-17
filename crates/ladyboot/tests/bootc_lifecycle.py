"""Install and boot production archives on fresh disposable UEFI QEMU disks."""
import argparse
import json
from pathlib import Path
import re
import shutil
import signal
import subprocess
import tarfile

from network_vm import owned_directory, prepare, read_log, safe_qemu_path, wait_for


def records(serial):
    statuses = {}
    observations = []
    name, buffer = None, []
    # Kernel remount messages can appear between the service's JSON markers.
    # Only use records from the guest script or bootc on the shared console.
    journal = re.compile(r'^(?:localhost login: )?\[\s*\d+\.\d+\]\s+'
                         r'(?:lifecycle_guest\.sh|sh|bootc)\[\d+\]:\s?(.*)$')
    for raw in serial.splitlines():
        match = journal.match(raw)
        if not match:
            continue
        line = match.group(1)
        if line.startswith('LADYBOOT_STATUS_BEGIN '):
            if name is not None or line.split()[-1] in statuses:
                raise ValueError('nested or duplicate status record')
            name, buffer = line.split()[-1], []
        elif line == 'LADYBOOT_STATUS_END':
            assert name is not None
            statuses[name] = json.loads('\n'.join(buffer))
            name = None
        elif name is not None:
            buffer.append(line)
        elif line.startswith('LADYBOOT_OBSERVATION '):
            observations.append(dict(item.split('=', 1) for item in line.split()[1:]))
    assert name is None, 'incomplete status record'
    return statuses, observations


def boot(qemu, firmware, variables, target, directory, installer=None, rootfs=None, *,
         interrupt=False, accel='tcg'):
    directory.mkdir(mode=0o700, exist_ok=False)
    cpu = {'tcg': 'max', 'kvm': 'host'}[accel]
    command = [qemu, '-machine', f'q35,accel={accel}', '-cpu', cpu, '-smp', '2', '-m', '2048',
               '-nographic', '-no-reboot', '-monitor', 'none', '-nic', 'none',
               '-drive', f'if=pflash,format=raw,readonly=on,file={firmware / "OVMF_CODE.fd"}',
               '-drive', f'if=pflash,format=raw,file={variables}',
               '-device', 'virtio-scsi-pci,id=scsi0,addr=0x3',
               '-drive', f'file={target},format=raw,if=none,id=targetdisk',
               '-device', 'scsi-hd,drive=targetdisk,bus=scsi0.0,scsi-id=1,serial=ladyboot-target',
               '-device', 'virtio-rng-pci']
    if installer:
        kernels = list((rootfs / 'usr/lib/modules').glob('*/vmlinuz'))
        assert len(kernels) == 1
        # The offline installer needs local storage only. Boot its service
        # directly so multi-user networking cannot delay disk qualification.
        command.extend(['-drive', f'file={installer},format=raw,if=none,id=installerdisk',
                        '-device', 'scsi-hd,drive=installerdisk,bus=scsi0.0,scsi-id=0',
                        '-kernel', str(kernels[0]), '-initrd', str(kernels[0].parent / 'initramfs.img'),
                        '-append', 'root=LABEL=network-test console=ttyS0 panic=1 '
                                   'systemd.unit=ladyboot-lifecycle-install.service'])
    else:
        assert '-kernel' not in command and '-initrd' not in command
    (directory / 'command.json').write_text(json.dumps(command, indent=2) + '\n')
    with (directory / 'serial.log').open('x') as log:
        process = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT)
    try:
        if interrupt:
            wait_for(process, directory / 'serial.log', 1200, 'LADYBOOT_RESET_READY')
            # Only the disposable QEMU process is stopped. An orderly guest
            # shutdown here would finalize the deployment we want to interrupt.
            process.kill()
            process.wait(timeout=10)
        else:
            wait_for(process, directory / 'serial.log', 1200)
    finally:
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
        (directory / 'qemu-result.json').write_text(json.dumps({'returncode': process.returncode}) + '\n')
    if process.returncode != (-signal.SIGKILL if interrupt else 0):
        raise RuntimeError(f'unexpected QEMU exit {process.returncode} in {directory.name}')
    return read_log(directory / 'serial.log')


def archive_digest(path):
    # The Nix conversion check has already verified the descriptor and blobs.
    with tarfile.open(path, 'r:') as archive:
        index = archive.getmember('index.json')
        if not index.isfile() or index.size > 1024**2:
            raise ValueError('invalid OCI index')
        descriptor, = json.load(archive.extractfile(index))['manifests']
        digest = descriptor['digest']
        if not re.fullmatch(r'sha256:[0-9a-f]{64}', digest):
            raise ValueError('invalid OCI digest')
        return digest


def verify_phase(phase, statuses, original, updated):
    def check(record, slot, expected):
        entry = statuses[record]['status'][slot]
        actual = None if entry is None else entry['image']['imageDigest']
        if actual != expected:
            raise ValueError(f'{phase} {record} {slot}: expected {expected}, observed {actual}')

    check('booted', 'booted', updated if phase == 'updated' else original)
    check('booted', 'staged', None)
    if phase in ('prepare', 'recover'):
        record = 'rejected-truncated-image' if phase == 'prepare' else 'metadata-only'
        check(record, 'booted', original)
        check(record, 'staged', None)
    elif phase in ('interrupt', 'stage'):
        check('staged-update', 'booted', original)
        check('staged-update', 'staged', updated)
    elif phase == 'updated':
        check('booted', 'rollback', original)
        check('rollback-queued', 'booted', updated)
        check('rollback-queued', 'rollback', original)
        if statuses['rollback-queued']['status']['rollbackQueued'] is not True:
            raise ValueError('rollback was not queued')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--installer-rootfs', required=True, type=Path)
    parser.add_argument('--qemu', required=True)
    parser.add_argument('--accel', choices=['tcg', 'kvm'], default='tcg')
    parser.add_argument('--mkfs', required=True)
    parser.add_argument('--firmware', required=True, type=Path)
    parser.add_argument('--output', required=True, type=Path)
    args = parser.parse_args()
    for path in [args.output, args.installer_rootfs, args.firmware]:
        safe_qemu_path(path)
    owned_directory(args.output.parent)
    assert args.installer_rootfs.is_dir() and not args.installer_rootfs.is_symlink()
    args.output.mkdir(mode=0o700, exist_ok=False)
    result = {'passed': False, 'installed': False, 'uefi_boots': 0,
              'network_qualified': False, 'stages': {}}
    try:
        archives = args.installer_rootfs / 'opt/qualification'
        original, updated = (archive_digest(archives / f'os-v{version}.oci.tar') for version in (1, 2))
        if original == updated:
            raise ValueError('lifecycle qualification requires two distinct OS archives')
        result['expected_digests'] = {'original': original, 'updated': updated}
        installer = prepare(args.installer_rootfs, args.output / 'installer-disk', args.mkfs)
        target = args.output / 'target.raw'
        with target.open('xb') as stream:
            stream.truncate(16 * 1024**3)
        variables = args.output / 'OVMF_VARS.fd'
        shutil.copyfile(args.firmware / 'OVMF_VARS.fd', variables)
        serial = boot(args.qemu, args.firmware, variables, target, args.output / 'install',
                      installer, args.installer_rootfs, accel=args.accel)
        assert 'LADYBOOT_INSTALL_OK' in serial, 'installation did not succeed'
        result['installed'] = True
        machine = None
        boot_ids = set()
        for phase, version in [('prepare', '1'), ('recover', '1'), ('interrupt', '1'), ('stage', '1'),
                               ('updated', '2'), ('rolled-back', '1'), ('collision', '1')]:
            serial = boot(args.qemu, args.firmware, variables, target, args.output / phase,
                          interrupt=phase == 'interrupt', accel=args.accel)
            assert f'LADYBOOT_PHASE_OK {phase}' in serial, f'guest failed phase {phase}'
            statuses, observations = records(serial)
            assert len(observations) == 1
            row = observations[0]
            assert row['phase'] == phase and row['version'] == version and row['home_uid'] == '1000'
            assert re.fullmatch('[0-9a-f]{32}', row['machine']) and row['machine'] != '0' * 32
            if machine is None:
                machine = row['machine']
            assert row['machine'] == machine
            if not re.fullmatch(r'[0-9a-f]{32}', row['boot_id']) or row['boot_id'] in boot_ids:
                raise ValueError(f'{phase} did not report a fresh boot ID')
            boot_ids.add(row['boot_id'])
            verify_phase(phase, statuses, original, updated)
            result['uefi_boots'] += 1
            result['stages'][phase] = {'observation': row, 'statuses': statuses}
        assert 'LADYBOOT_LIFECYCLE_OK' in serial
        result['passed'] = True
    except Exception as error:
        result['error'] = f'{type(error).__name__}: {error}'
    finally:
        (args.output / 'result.json').write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps(result, indent=2))
    if not result['passed']:
        raise SystemExit(1)


if __name__ == '__main__':
    main()
