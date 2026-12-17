#!/bin/busybox sh
# Firecracker initramfs. Load only modules pinned to the guest kernel.
set -eu
[ "$$" = 1 ] && [ -f /lady-boot ] || exit 1
export PATH=/bin
/bin/busybox --install -s /bin
mount -t proc proc /proc
mount -t devtmpfs devtmpfs /dev
for mod in overlay vsock vmw_vsock_virtio_transport_common vmw_vsock_virtio_transport; do
    insmod "/$mod.ko"
done
ln -s /proc/self/fd /dev/fd
mount -t ext4 -o ro,noload /dev/vda /lower
mount --bind /dev /lower/dev
if grep -qw lady_prep /proc/cmdline; then
    chroot /lower /srv/openshell-vm-sandbox-init.sh
    sync
    echo LADY_PREPARED
    reboot -f
fi
umount /proc
umount /dev
exec switch_root /lower /srv/openshell-vm-sandbox-init.sh
