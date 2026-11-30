#!/bin/sh
# Chapter 16, on the client: how long one 1 MiB response takes, on a new
# connection and on a kept one (curl, five times each), then the client's
# view of its TCP for the last one (ss -tin while a transfer runs).
# Usage: sh big1m.sh URL
U=${1:?usage: big1m.sh URL}
F="%{time_connect} connect, %{time_starttransfer} first byte, %{time_total} total\n"
for i in 1 2 3 4 5; do
  curl -s -o /dev/null -w "new connection: $F" "$U/1m.bin"
done
curl -s -o /dev/null -o /dev/null -o /dev/null -o /dev/null -o /dev/null \
  -w "kept connection: $F" "$U/1m.bin" "$U/1m.bin" "$U/1m.bin" "$U/1m.bin" \
  "$U/1m.bin"
