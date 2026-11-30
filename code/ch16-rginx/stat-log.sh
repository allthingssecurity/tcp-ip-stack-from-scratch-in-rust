#!/bin/sh
# Chapter 14's, unchanged. Samples /proc/stat once a second for SECS
# seconds: a "t" line with the Unix time, then one line per CPU.
# summarize.py takes the samples that fall inside each load's window
# (the client prints the windows) and turns them into busy CPU time per
# request.
# Usage: sh stat-log.sh SECS
end=$(($(date +%s) + ${1:-60}))
while [ "$(date +%s)" -lt "$end" ]; do
  echo "t $(date +%s.%N)"
  grep "^cpu[0-9]" /proc/stat
  sleep 1
done
