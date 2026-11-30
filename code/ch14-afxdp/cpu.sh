#!/bin/sh
# Where the CPUs' time went over SECS seconds, from /proc/stat: per CPU,
# the share in user space, in the kernel (system + irq), in softirq (the
# NIC's receive and transmit processing) and idle. Run it on the server
# while a client loads it, to see what each request costs.
# Usage: sh cpu.sh [SECS]
SECS=${1:-10}
a=$(grep "^cpu" /proc/stat); sleep "$SECS"; b=$(grep "^cpu" /proc/stat)
printf "%s\n%s\n" "$a" "$b" | awk -v secs="$SECS" '
  { n = $1; if (n in u) {
      du = $2 + $3 - u[n]; ds = $4 + $7 - s[n]; dq = $8 - q[n]
      di = $5 + $6 - i[n]; dt = du + ds + dq + di + $9 - st[n]
      printf "%-5s user %5.1f%%  kernel %5.1f%%  softirq %5.1f%%  idle %5.1f%%\n",
        n, 100 * du / dt, 100 * ds / dt, 100 * dq / dt, 100 * di / dt
    } else { u[n] = $2 + $3; s[n] = $4 + $7; q[n] = $8; i[n] = $5 + $6; st[n] = $9 } }'
echo "over $SECS s"
