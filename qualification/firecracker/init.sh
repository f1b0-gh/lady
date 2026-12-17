#!/bin/busybox sh
# Root only inside the networkless outer guest.
set -eu
[ "$$" = 1 ] && [ -f /data/lady-outer ] || exit 1
export PATH=/bin
/bin/busybox --install -s /bin
mount -t proc proc /proc
grep -qw lady_outer /proc/cmdline || exit 1
if [ "$0" = /init ]; then
    mount -t tmpfs -o size=256m nodev /next
    cp -a /bin /lib /lib64 /data /next/
    cp /init /next/runner
    chmod 755 /next/runner
    mkdir /next/dev /next/proc /next/sys /next/jails /next/tmp
    umount /proc
    exec switch_root /next /runner
fi
mount -t devtmpfs devtmpfs /dev
mount -t sysfs sysfs /sys
mount -t cgroup2 none /sys/fs/cgroup
stty raw -echo
for mod in irqbypass kvm ccp kvm-amd; do insmod /data/$mod.ko; done
test -c /dev/kvm
echo KVM
jail=/jails/firecracker/fixture/root
group=/sys/fs/cgroup/firecracker/fixture
mkdir -p "$jail"
mv /data/vmlinux /data/boot.cpio "$jail/"
for disk in vda vdb vdc; do
    if [ "$disk" = vdc ] && [ ! -b /dev/vdc ]; then continue; fi
    test -b "/dev/$disk"
    cp -a "/dev/$disk" "$jail/$disk"
    if [ "$disk" = vdb ]; then
        test "$(cat /sys/block/vdb/ro)" = 0
        chown 65534:65534 "$jail/$disk"
        chmod 600 "$jail/$disk"
    else
        test "$(cat /sys/block/"$disk"/ro)" = 1
        chmod 444 "$jail/$disk"
    fi
done
mode=prep
if grep -qw lady_control /proc/cmdline; then
    mode=sandbox
    test -c /dev/vport0p1
    test "$(cat /sys/block/vdb/size)" = 196608
fi
mv "/data/$mode.json" "$jail/config.json"
chmod 444 "$jail/config.json" "$jail/vmlinux" "$jail/boot.cpio"
memory=536870912
disk=$(( $(cat /sys/block/vdb/size) * 512 ))
jailer --id fixture --exec-file /bin/firecracker --uid 65534 --gid 65534 \
    --chroot-base-dir /jails --cgroup-version 2 --cgroup "memory.max=$memory" \
    --cgroup pids.max=24 --cgroup 'cpu.max=100000 100000' --resource-limit "fsize=$disk" \
    -- --no-api --config-file config.json --level Error >/tmp/vmm.log 2>&1 </dev/null &
pid=$!
for i in $(seq 1 400); do
    if [ -S "$jail/channel" ] || ! kill -0 "$pid" 2>/dev/null; then break; fi
    sleep 0.02
done
if [ ! -S "$jail/channel" ]; then exit 1; fi
observe() {
    test "$(cat "$group/cgroup.procs")" = "$pid"
    test "$(cat "$group/cpu.max")" = '100000 100000'
    test "$(cat "$group/memory.max")" = "$memory"
    test "$(cat "$group/pids.max")" = 24
    test "$(stat -Lc %d:%i /proc/$pid/root)" = "$(stat -c %d:%i "$jail")"
    test "$(readlink /proc/$pid/ns/mnt)" != "$(readlink /proc/1/ns/mnt)"
    test "$(sha256sum /proc/$pid/exe | cut -d' ' -f1)" = "$(sha256sum /bin/firecracker | cut -d' ' -f1)"
    grep -Eq "^Max file size +$disk +$disk " /proc/$pid/limits
    count=0
    for task in /proc/$pid/task/*; do
        grep -Eq '^Uid:[[:space:]]+65534[[:space:]]+65534[[:space:]]+65534[[:space:]]+65534$' "$task/status"
        grep -Eq '^Gid:[[:space:]]+65534[[:space:]]+65534[[:space:]]+65534[[:space:]]+65534$' "$task/status"
        grep -Eq '^CapEff:[[:space:]]+0+$' "$task/status"
        grep -Eq '^Seccomp:[[:space:]]+2$' "$task/status"
        count=$((count+1))
    done
    test "$count" -ge 2
}
sleep 0.12
observe
echo JAILED
if [ "$mode" = sandbox ]; then
    # Only the trusted outer guest owns this console. Never write guest
    # output or the Firecracker log to it.
    boot=$(sha256sum /bin/firecracker /bin/jailer "$jail/vmlinux" "$jail/config.json" |
        cut -d' ' -f1 | sha256sum | cut -d' ' -f1)
    exec 3<>/dev/ttyS1
    stty raw -echo <&3
    socat UNIX-LISTEN:"$jail/channel_5500",user=65534,group=65534,mode=0600,fork,max-children=1 OPEN:/dev/vport0p1,rdwr 3>&- &
    relay=$!
fi
while kill -0 "$pid" 2>/dev/null; do
    if [ "$mode" = prep ]; then
        sleep 0.1
    elif read -r -t 1 challenge <&3; then
        test "${#challenge}" = 64
        kill -0 "$relay"
        observe
        echo "OBSERVED $challenge $boot $pid $relay" >&3
    fi
done
wait "$pid"
if [ "$mode" = prep ]; then
    grep -q '^LADY_PREPARED' /tmp/vmm.log
    ! grep -q 'Kernel panic' /tmp/vmm.log || exit 1
fi
grep -q '^oom_kill 0$' "$group/memory.events"
sync
echo EXITED
poweroff -f
