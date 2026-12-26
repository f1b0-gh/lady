#!/bin/busybox sh
# Fixed synthetic build and test in the inner guest.
set -eu
/bin/compile
status=0
./check || status=$?
test "$status" = 42
