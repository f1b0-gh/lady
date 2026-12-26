#!/bin/busybox sh
# PID 1 of the disposable outer guest. Never source or run on a host.
set -eu
[ "$$" = 1 ] && [ -f /lady-nested-test ] || exit 1
export PATH=/bin
/bin/busybox --install -s /bin
mount -t proc proc /proc
grep -qw lady_nested_test /proc/cmdline || exit 1
if [ "$0" = /init ]; then
    # pivot_root in the jailer needs a real mount as its starting root.
    size=480m
    if grep -qw lady_check /proc/cmdline; then size=1600m; fi
    mount -t tmpfs -o size="$size" nodev /next
    cp -a /bin /lib /lib64 /data /lady-nested-test /next/
    if grep -qw lady_check /proc/cmdline; then
        test -x /bin/submit
        cp /lady-request /next/data/request
    fi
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
for mod in irqbypass kvm ccp kvm-amd; do
    insmod /data/$mod.ko
done
test -c /dev/kvm
echo "KVM ready"
jail=/jails/firecracker/fixture/root
group=/sys/fs/cgroup/firecracker/fixture
if test -f /data/request; then
    phases=check
    disk=1073741824
    # The outer kernel charges writes to the tmpfs disk to the VMM cgroup.
    # Bound guest RAM, the full backing disk and 64 MiB of VMM overhead.
    memory=$((disk + (512 + 64) * 1024 * 1024))
    truncate -s "$disk" /data/blank
    MKE2FS_CONFIG=/data/mke2fs.conf mkfs.ext4 -Fq -O ^has_journal /data/blank >/tmp/mkfs.log 2>&1
else
    phases="stored recovered"
    memory=268435456
    disk=8388608
    exec 3<>/dev/ttyS1
    stty raw -echo <&3
fi
base=$(sha256sum /data/vmlinux /data/root.ext4 /data/config.json)
start_vm() {
    mkdir -p "$jail"
    mv /data/vmlinux /data/root.ext4 /data/blank /data/config.json "$jail/"
    chmod 444 "$jail/vmlinux" "$jail/root.ext4" "$jail/config.json"
    chown 65534:65534 "$jail/blank"
    chmod 600 "$jail/blank"
    jailer --id fixture --exec-file /bin/firecracker --uid 65534 --gid 65534 \
        --chroot-base-dir /jails --cgroup-version 2 --cgroup "memory.max=$memory" \
        --cgroup pids.max=24 --cgroup 'cpu.max=50000 100000' --resource-limit "fsize=$disk" \
        -- --no-api --config-file config.json --level Error >/tmp/vmm.log 2>&1 </dev/null &
    pid=$!
    for i in $(seq 1 300); do
        if grep -q '^LAB listening' /tmp/vmm.log; then break; fi
        if ! kill -0 "$pid" 2>/dev/null; then break; fi
        sleep 0.05
    done
    if ! grep -q '^LAB listening' /tmp/vmm.log; then
        tail -c 2048 /tmp/vmm.log
        exit 1
    fi
    # Read from the outer kernel independently of any messages from the inner guest.
    test "$(cat "$group/cgroup.procs")" = "$pid"
    test "$(cat "$group/cpu.max")" = '50000 100000'
    test "$(cat "$group/memory.max")" = "$memory"
    test "$(cat "$group/pids.max")" = 24
    test "$(stat -c %s "$jail/blank")" = "$disk"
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
    if test "$phase" = check; then
        echo JAILED
    else
        echo "JAILED $count $(cat "$group/memory.peak")"
    fi
}
for phase in $phases; do
    start_vm
    if test "$phase" = check; then
        socat -T150 EXEC:/bin/submit UNIX-CONNECT:"$jail/channel" >/tmp/transfer 2>&1 &
        link=$!
        wait "$link" || true
        grep -q '^oom_kill 0$' "$group/memory.events"
    else
        socat -T25 - UNIX-CONNECT:"$jail/channel" </dev/ttyS0 >/dev/ttyS0 &
        link=$!
        # Only the outer controller can cut the VMM.
        read -r command <&3
        test "$command" = "$phase"
    fi
    rss=$(awk '/^VmHWM:/ {print $2}' "/proc/$pid/status")
    test "$rss" -gt 0
    kill -KILL "$pid"
    wait "$pid" 2>/dev/null || test "$?" -eq 137
    if test "$phase" != check; then wait "$link" 2>/dev/null || true; fi
    test ! -e "/proc/$pid" && test ! -e "/proc/$link"
    grep -q '^populated 0$' "$group/cgroup.events"
    if test "$phase" != check; then echo "PEAK $(cat "$group/memory.peak") $rss"; fi
    rmdir "$group"
    mv "$jail/vmlinux" "$jail/root.ext4" "$jail/config.json" /data/
    test "$(sha256sum /data/vmlinux /data/root.ext4 /data/config.json)" = "$base"
    if test "$phase" = stored; then
        mv "$jail/blank" /data/
    fi
    rm -r /jails/firecracker/fixture
    test ! -e "$jail/channel" && test ! -e "$jail" && test ! -e "$group"
    echo CLEANED
    if test "$phase" = check; then cat /tmp/result; fi
done
poweroff -f
