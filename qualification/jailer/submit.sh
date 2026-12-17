#!/bin/busybox sh
# Runs under socat in the networkless outer guest, after host-side admission.
set -eu
test -f /lady-nested-test
echo "CONNECT 8050"
read -r ack port
test "$ack" = OK && test -n "$port" || exit 1
read -r ready nonce
test "$ready" = READY && test "${#nonce}" = 32 || exit 1
read -r probe
test "$probe" = 'PROBE ipc-ok landlock-denied truncate-denied unreachable'
read -r generation digest size </data/request
cat /data/request
read -r verdict session result
test "$generation" = "$session" && test "$digest" = "$result" || exit 1
case "$verdict" in
    PASS|FAIL) echo "$verdict $session $result" >/tmp/result ;;
    *) exit 1 ;;
esac
