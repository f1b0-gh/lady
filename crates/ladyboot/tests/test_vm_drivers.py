"""Refusals must happen before disk creation or external tool execution."""
import io
import json
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest import mock

import podman_vm
import network_vm
import bootc_lifecycle
import lifecycle_install

from bootc_lifecycle import records
from network_vm import read_log


class DriverRefusals(unittest.TestCase):
    def invoke(self, directory, output, lifecycle):
        root = directory / 'rootfs'
        root.mkdir(exist_ok=True)
        firmware = directory / 'firmware'
        firmware.mkdir(exist_ok=True)
        (firmware / 'OVMF_VARS.fd').write_bytes(b'fixture')
        source = Path(__file__).parent
        if lifecycle == 'podman':
            command = [sys.executable, str(source / 'podman_vm.py'), '--rootfs', str(root)]
        elif lifecycle:
            command = [sys.executable, str(source / 'bootc_lifecycle.py'), '--installer-rootfs', str(root),
                       '--firmware', str(firmware)]
        else:
            command = [sys.executable, str(source / 'network_vm.py'), '--rootfs', str(root),
                       '--peer-rootfs', str(root)]
        # Neither tool may be reached. Python rejects mkfs/QEMU flags if reached.
        command += ['--qemu', sys.executable, '--mkfs', sys.executable, '--output', str(output)]
        result = subprocess.run(command, capture_output=True, text=True, timeout=30)
        self.assertNotEqual(result.returncode, 0)

    def test_ambiguous_qemu_paths_refused_before_creating_disks(self):
        for lifecycle in [False, True, 'podman']:
            for name in ['out,format=raw', 'out\nline']:
                with self.subTest(lifecycle=lifecycle, name=name), tempfile.TemporaryDirectory() as temp:
                    directory = Path(temp)
                    output = directory / name
                    self.invoke(directory, output, lifecycle)
                    self.assertFalse(output.exists(), 'unsafe QEMU path created output before refusal')

    def test_linked_parent_refused_without_touching_its_target(self):
        for lifecycle in [False, True, 'podman']:
            with self.subTest(lifecycle=lifecycle), tempfile.TemporaryDirectory() as temp:
                directory = Path(temp)
                target = directory / 'actual'
                target.mkdir()
                linked = directory / 'linked'
                linked.symlink_to(target)
                self.invoke(directory, linked / 'output', lifecycle)
                self.assertEqual(list(target.iterdir()), [])
                nested = target / 'nested'
                nested.mkdir()
                self.invoke(directory, linked / 'nested' / 'output', lifecycle)
                self.assertEqual(list(nested.iterdir()), [])

    def test_podman_timeout_retains_failure_result(self):
        class StuckProcess:
            returncode = None
            terminating = False
            def poll(self):
                return self.returncode
            def wait(self, timeout=None):
                if self.returncode is None:
                    raise subprocess.TimeoutExpired('synthetic-qemu', timeout)
                return self.returncode
            def terminate(self):
                self.terminating = True
            def kill(self):
                if not self.terminating:
                    raise AssertionError('guest was killed before a graceful stop attempt')
                self.returncode = -9

        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            root = directory / 'rootfs'
            kernel = root / 'usr/lib/modules/test/vmlinuz'
            kernel.parent.mkdir(parents=True)
            kernel.write_bytes(b'fixture')
            (kernel.parent / 'initramfs.img').write_bytes(b'fixture')
            output = directory / 'output'
            argv = ['podman_vm.py', '--rootfs', str(root), '--qemu', 'synthetic-qemu',
                    '--mkfs', 'synthetic-mkfs', '--output', str(output), '--timeout', '30']
            with mock.patch.object(sys, 'argv', argv), \
                 mock.patch.object(podman_vm.subprocess, 'run'), \
                 mock.patch.object(podman_vm.subprocess, 'Popen', return_value=StuckProcess()), \
                 mock.patch.object(podman_vm, 'wait_for', create=True, side_effect=TimeoutError('fixture timeout')):
                with self.assertRaises(SystemExit):
                    podman_vm.main()
            self.assertTrue((output / 'result.json').is_file(), 'timeout lost its structured failure result')
            result = json.loads((output / 'result.json').read_text())
            self.assertFalse(result['passed'])
            self.assertEqual(result['qemu_returncode'], -9)
            self.assertIn('Timeout', result['error'])

    def test_network_refuses_a_pre_nts_success_marker(self):
        class Completed:
            returncode = 0
            def poll(self): return 0
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            root = directory / 'rootfs'
            root.mkdir()
            output = directory / 'output'
            def prepare(_root, path, _mkfs):
                path.mkdir()
                return path / 'synthetic-disk'
            def launch(_qemu, _root, path, *_args):
                (path / 'serial.log').write_text('LADYBOOT_NETWORK_OK\nLADYBOOT_PEER_RESULT {}\n')
                return Completed()
            argv = ['network_vm.py', '--rootfs', str(root), '--peer-rootfs', str(root),
                    '--qemu', 'unused', '--mkfs', 'unused', '--output', str(output)]
            with mock.patch.object(sys, 'argv', argv), \
                 mock.patch.object(network_vm, 'prepare', side_effect=prepare), \
                 mock.patch.object(network_vm, 'launch', side_effect=launch), \
                 mock.patch.object(network_vm, 'wait_for'):
                with self.assertRaises(SystemExit):
                    network_vm.main()
            self.assertFalse(json.loads((output / 'result.json').read_text())['passed'])


    def test_installer_reopens_only_the_new_root_and_remounts_before_writing(self):
        class ReachedMount(Exception):
            pass
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / 'sys/firmware/efi').mkdir(parents=True)
            (root / 'sys/block/sda').mkdir(parents=True)
            disk = {'path': '/dev/sda', 'serial': 'ladyboot-target', 'type': 'disk', 'size': 16 * 1024**3}
            partition = {'path': '/dev/sda3', 'label': 'root', 'pkname': 'sda',
                         'type': 'part', 'fstype': 'ext4', 'ro': True, 'mountpoints': [None]}
            def output(command, **_kwargs):
                if command[0] == 'wipefs':
                    return ''
                devices = [disk, partition] if '/dev/sda' in command else [disk]
                return json.dumps({'blockdevices': devices})
            events = []
            def run(command, **_kwargs):
                if 'bootc' in command:
                    events.append(command[:8])
                if command[0] == 'blockdev':
                    events.append(command)
                if command[0] == 'mount':
                    self.assertTrue(Path(command[-1]).is_dir())
                    events.append(command[:-1])
                    if 'remount,rw' in command:
                        raise ReachedMount
            with mock.patch.object(lifecycle_install, 'Path',
                                   side_effect=lambda name: root / name.removeprefix('/')), \
                 mock.patch.object(lifecycle_install.subprocess, 'check_output',
                                   side_effect=output), \
                 mock.patch.object(lifecycle_install, 'run', side_effect=run):
                with self.assertRaises(ReachedMount):
                    lifecycle_install.main()
            self.assertEqual(events, [
                ['unshare', '--mount', '--propagation', 'private', '--', 'bootc', 'install', 'to-disk'],
                ['blockdev', '--setrw', '/dev/sda3'],
                ['mount', '/dev/sda3'],
                ['mount', '-o', 'remount,rw', '/dev/sda3'],
            ])

    def test_installed_root_requires_a_unique_unmounted_child_of_the_same_disk(self):
        disk = {'path': '/dev/sda', 'serial': 'ladyboot-target', 'type': 'disk', 'size': 16 * 1024**3}
        root = {'path': '/dev/sda3', 'label': 'root', 'pkname': 'sda',
                'type': 'part', 'fstype': 'ext4', 'ro': False, 'mountpoints': [None]}
        for rows in [[disk], [disk, root, dict(root, path='/dev/sda4')],
                     [disk, dict(root, pkname='sdb')], [disk, dict(root, path='/dev/sdb3')],
                     [disk, dict(root, path='/dev/sda3/../sdb')], [disk, dict(root, fstype='vfat')],
                     [disk, dict(root, mountpoints=['/'])], [dict(disk, serial='other'), root]]:
            with self.subTest(rows=rows), self.assertRaises(ValueError):
                lifecycle_install.installed_root('/dev/sda', rows)
        self.assertEqual(lifecycle_install.installed_root('/dev/sda', [disk, root]), root)

    def test_installer_target_selection_survives_reversed_disk_names(self):
        for target, installer in [('/dev/sda', '/dev/sdb'), ('/dev/sdb', '/dev/sda')]:
            with self.subTest(target=target):
                devices = [
                    {'path': installer, 'serial': None, 'type': 'disk', 'size': 8 * 1024**3},
                    {'path': target, 'serial': 'ladyboot-target', 'type': 'disk', 'size': 16 * 1024**3},
                ]
                self.assertEqual(lifecycle_install.target_disk(devices), target)

    def test_installer_rejects_ambiguous_or_invalid_targets_before_install(self):
        target = {'path': '/dev/sda', 'serial': 'ladyboot-target', 'type': 'disk', 'size': 16 * 1024**3}
        for devices in [[], [target, dict(target, path='/dev/sdb')],
                        [dict(target, size=8 * 1024**3)], [dict(target, type='part')],
                        [dict(target, path='/dev/sda1')], [dict(target, path='/dev/../sda')]]:
            with self.subTest(devices=devices), self.assertRaises(ValueError):
                lifecycle_install.target_disk(devices)

    def test_installer_rejects_a_whole_disk_filesystem_before_install(self):
        disk = {'path': '/dev/sda', 'serial': 'ladyboot-target', 'type': 'disk', 'size': 16 * 1024**3}
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / 'sys/firmware/efi').mkdir(parents=True)
            (root / 'sys/block/sda').mkdir(parents=True)
            with mock.patch.object(lifecycle_install, 'Path',
                                   side_effect=lambda name: root / name.removeprefix('/')), \
                 mock.patch.object(lifecycle_install, 'devices', return_value=[disk]), \
                 mock.patch.object(lifecycle_install.subprocess, 'check_output', return_value='ext4'), \
                 mock.patch.object(lifecycle_install, 'run') as run:
                with self.assertRaisesRegex(ValueError, 'not blank'):
                    lifecycle_install.main()
                self.assertEqual([call.args[0][0] for call in run.call_args_list], ['udevadm'])

    def test_installer_boot_uses_the_prepared_filesystem_label(self):
        class Completed:
            returncode = 0
            def poll(self): return 0
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            root = directory / 'rootfs'
            kernel = root / 'usr/lib/modules/test/vmlinuz'
            kernel.parent.mkdir(parents=True)
            kernel.write_bytes(b'fixture')
            (kernel.parent / 'initramfs.img').write_bytes(b'fixture')
            with mock.patch.object(network_vm.subprocess, 'run') as mkfs:
                installer = network_vm.prepare(root, directory / 'installer', 'synthetic-mkfs')
            command = mkfs.call_args.args[0]
            label = command[command.index('-L') + 1]
            with mock.patch.object(bootc_lifecycle.subprocess, 'Popen', return_value=Completed()) as qemu, \
                 mock.patch.object(bootc_lifecycle, 'wait_for'):
                bootc_lifecycle.boot('synthetic-qemu', directory, directory / 'vars',
                                     directory / 'target', directory / 'boot', installer, root)
            command = qemu.call_args.args[0]
            kernel_args = command[command.index('-append') + 1].split()
            self.assertIn('root=LABEL=' + label, kernel_args)
            self.assertIn('systemd.unit=ladyboot-lifecycle-install.service', kernel_args)

    def test_log_size_checked_before_reading(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / 'serial.log'
            with path.open('xb') as stream:
                stream.truncate(16 * 1024**2 + 1)
            with self.assertRaises(ValueError):
                read_log(path)

    def test_interruption_requires_a_live_guest_waiting_after_the_sync(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            qemu = root / 'fixture'
            qemu.write_text(f'#!{sys.executable}\nimport time\n'
                            'print("LADYBOOT_RESET_READY", flush=True)\ntime.sleep(10)\n')
            qemu.chmod(0o700)
            args = (str(qemu), root, root / 'vars', root / 'target')
            serial = bootc_lifecycle.boot(*args, root / 'interrupted', interrupt=True)
            self.assertIn('LADYBOOT_RESET_READY', serial)
            qemu.write_text(f'#!{sys.executable}\nprint("normal exit")\n')
            with self.assertRaises(RuntimeError):
                bootc_lifecycle.boot(*args, root / 'clean', interrupt=True)

    def test_explicit_kvm_boot_keeps_disk_only_and_offline(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            qemu = root / 'fixture'
            qemu.write_text(f'#!{sys.executable}\n')
            qemu.chmod(0o700)
            bootc_lifecycle.boot(str(qemu), root, root / 'vars', root / 'target',
                                 root / 'boot', accel='kvm')
            command = json.loads((root / 'boot/command.json').read_text())
            self.assertIn('q35,accel=kvm', command)
            self.assertEqual(command[command.index('-cpu') + 1], 'host')
            self.assertEqual(command[command.index('-nic') + 1], 'none')
            self.assertNotIn('-kernel', command)
            self.assertNotIn('-initrd', command)

    def test_expected_os_identity_requires_one_oci_manifest(self):
        digest = 'sha256:' + '3' * 64
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / 'os.tar'
            for digests in [[digest], [], [digest, digest], ['sha256:abc']]:
                index = json.dumps({'manifests': [{'digest': item} for item in digests]}).encode()
                with tarfile.open(path, 'w') as archive:
                    info = tarfile.TarInfo('index.json')
                    info.size = len(index)
                    archive.addfile(info, io.BytesIO(index))
                if digests == [digest]:
                    self.assertEqual(bootc_lifecycle.archive_digest(path), digest)
                else:
                    with self.assertRaises(ValueError):
                        bootc_lifecycle.archive_digest(path)

    def test_recovery_requires_the_original_boot_and_exact_restaged_image(self):
        def image(digit):
            return {'image': {'imageDigest': 'sha256:' + digit * 64}}
        original, updated = ('sha256:' + digit * 64 for digit in '12')
        statuses = {'booted': {'status': {'booted': image('1'), 'staged': None}},
                    'staged-update': {'status': {'booted': image('1'), 'staged': image('2')}}}
        bootc_lifecycle.verify_phase('stage', statuses, original, updated)
        for key, slot, value in [('booted', 'booted', image('2')), ('booted', 'staged', image('2')),
                                 ('staged-update', 'staged', image('3')),
                                 ('staged-update', 'booted', image('2'))]:
            with self.subTest(key=key, slot=slot), mock.patch.dict(statuses[key]['status'], {slot: value}):
                with self.assertRaises(ValueError):
                    bootc_lifecycle.verify_phase('stage', statuses, original, updated)

    def test_updated_boot_requires_rollback_to_the_original_digest(self):
        def image(value):
            return {'image': {'imageDigest': value}}
        original, updated = ('sha256:' + digit * 64 for digit in '12')
        running = {'booted': image(updated), 'rollback': image(original), 'staged': None}
        statuses = {'booted': {'status': running},
                    'rollback-queued': {'status': dict(running, rollbackQueued=True)}}
        bootc_lifecycle.verify_phase('updated', statuses, original, updated)
        running['rollback'] = image(updated)
        with self.assertRaises(ValueError):
            bootc_lifecycle.verify_phase('updated', statuses, original, updated)

    def test_journal_status_records_preserve_json_and_reject_truncation(self):
        serial = '''[  12.100] sh[25]: LADYBOOT_STATUS_BEGIN booted
[  12.109] EXT4-fs (sda3): re-mounted test-filesystem.
[  12.110] other[10]: {"status": "unrelated"}
[  12.101] bootc[26]: {"status": {"staged": null, "booted": {"incompatible": false}}}
localhost login: [  12.102] lifecycle_guest.sh[25]: LADYBOOT_STATUS_END
[  12.103] sh[25]: LADYBOOT_OBSERVATION phase=prepare version=1 machine=1234 home_uid=1000
'''
        statuses, observations = records(serial)
        self.assertEqual(statuses['booted']['status'], {'staged': None, 'booted': {'incompatible': False}})
        self.assertEqual(observations, [{'phase': 'prepare', 'version': '1', 'machine': '1234', 'home_uid': '1000'}])
        with self.assertRaises(AssertionError):
            records(serial.split('LADYBOOT_STATUS_END')[0])
        with self.assertRaises(json.JSONDecodeError):
            records(serial.replace('"staged": null', '"staged":'))
        with self.assertRaises(ValueError):
            records(serial + serial)


if __name__ == '__main__':
    unittest.main()
