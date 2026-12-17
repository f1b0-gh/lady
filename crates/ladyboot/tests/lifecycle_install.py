"""Install the production archive onto the newly created second guest disk."""
import json
import os
import re
from pathlib import Path
import shutil
import subprocess
import traceback


def run(command, timeout=120):
    print(json.dumps({'event': 'start', 'command': command, 'timeout': timeout}), flush=True)
    subprocess.run(command, check=True, timeout=timeout)


def target_disk(devices):
    targets = [device for device in devices if device.get('serial') == 'ladyboot-target'
               and device.get('type') == 'disk']
    if len(targets) != 1:
        raise ValueError('expected exactly one explicitly identified target')
    target_device = targets[0]['path']
    if not re.fullmatch(r'/dev/sd[a-z]+', target_device) or int(targets[0]['size']) != 16 * 1024**3:
        raise ValueError('expected a whole 16 GiB SCSI disk')
    return target_device


def installed_root(target, devices):
    roots = [device for device in devices if device.get('label') == 'root']
    if target_disk(devices) != target or len(roots) != 1:
        raise ValueError('expected one installed root on the original target')
    root = roots[0]
    if (root['type'] != 'part' or root['fstype'] != 'ext4' or any(root['mountpoints'])
            or root['pkname'] != target.removeprefix('/dev/')
            or not re.fullmatch(re.escape(target) + r'[1-9][0-9]*', root['path'])):
        raise ValueError(f'expected an unmounted ext4 partition of {target}, found {root}')
    return root


def devices(*arguments):
    return json.loads(subprocess.check_output(
        ['lsblk', '--json', '--bytes', '--list', '--output',
         'PATH,SERIAL,SIZE,TYPE,LABEL,PKNAME,FSTYPE,RO,MOUNTPOINTS', *arguments],
        text=True, timeout=10))['blockdevices']


def main():
    if not Path('/sys/firmware/efi').is_dir():
        raise ValueError('installer must boot with UEFI')
    # SCSI probing is asynchronous: /dev/sda and /dev/sdb can swap names.
    run(['udevadm', 'settle', '--timeout=30'])
    target_device = target_disk(devices('--nodeps'))
    name = target_device.removeprefix('/dev/')
    if list(Path('/sys/block/' + name).glob(name + '[0-9]*')) or subprocess.check_output(
            ['wipefs', '--no-act', '--noheadings', '--output', 'TYPE', target_device],
            text=True, timeout=10).strip():
        raise ValueError('target is not blank')
    source = '/opt/qualification/os-v1.oci.tar'
    target = '/var/lib/ladyboot-qualification/current.oci.tar'
    # bootc 1.6 leaves /run/bootc/storage bound to the target after a
    # successful install. Drop its mounts before checking the new partition.
    run(['unshare', '--mount', '--propagation', 'private', '--',
         'bootc', 'install', 'to-disk', '--filesystem=ext4',
         '--source-imgref=oci-archive:' + source, '--target-transport=oci-archive',
         '--target-imgref=' + target, '--karg=console=ttyS0', target_device], timeout=900)
    run(['udevadm', 'settle', '--timeout=30'])
    root = installed_root(target_device, devices(target_device))
    # bootc leaves the new filesystem read-only. Never reopen a global label.
    if root['ro']:
        run(['blockdev', '--setrw', root['path']])
    mount = Path('/mnt/lifecycle-target')
    mount.mkdir(parents=True)
    run(['mount', root['path'], str(mount)])
    try:
        run(['mount', '-o', 'remount,rw', root['path'], str(mount)])
        if mount.stat().st_dev != Path(root['path']).stat().st_rdev or os.statvfs(mount).f_flag & os.ST_RDONLY:
            raise ValueError('installed root is not the selected writable filesystem')
        if not any((mount / 'boot/loader/entries').glob('*.conf')):
            raise ValueError('missing installed boot entries')
        deployments = list((mount / 'ostree/deploy/default/deploy').glob('*.0'))
        assert len(deployments) == 1, deployments
        etc = deployments[0] / 'etc'
        var = mount / 'ostree/deploy/default/var'
        state = var / 'lib/ladyboot-qualification'
        state.mkdir(parents=True)
        for name in ['os-v1.oci.tar', 'os-v2.oci.tar', 'smoke.tar.gz', 'lifecycle_guest.sh']:
            shutil.copyfile('/opt/qualification/' + name, state / name)
        shutil.copyfile(state / 'os-v1.oci.tar', state / 'current.oci.tar')
        (state / 'lifecycle_guest.sh').chmod(0o755)
        (state / 'phase').write_text('prepare\n')
        unit = etc / 'systemd/system/ladyboot-lifecycle-test.service'
        unit.write_text('''[Unit]
Description=Disposable bootc lifecycle qualification
After=local-fs.target user@1000.service
[Service]
Type=oneshot
Environment=PATH=/usr/bin
ExecStart=/var/lib/ladyboot-qualification/lifecycle_guest.sh
StandardOutput=journal+console
StandardError=journal+console
TimeoutStartSec=1100
''')
        wants = unit.parent / 'multi-user.target.wants'
        wants.mkdir(exist_ok=True)
        (wants / unit.name).symlink_to('../' + unit.name)
        run(['sync'])
    finally:
        run(['umount', str(mount)])
    print('LADYBOOT_INSTALL_OK', flush=True)


if __name__ == '__main__':
    try:
        main()
    except Exception:
        traceback.print_exc()
        raise
    finally:
        run(['systemctl', 'poweroff', '--no-block'])
