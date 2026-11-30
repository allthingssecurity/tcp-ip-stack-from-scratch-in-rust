#!/bin/sh
# Mirror the book's code/ folder (or some chapters of it) to ~/code on a VM.
# Build outputs are left out; the VM keeps its own.
# Usage: ./push.sh NAME [chNN-dir ...]
. "$(dirname "$0")/env.sh"
NAME=${1:?usage: push.sh NAME [chNN-dir ...]}; shift
cd "$(dirname "$0")/.." || exit 1
[ $# -gt 0 ] || set -- $(ls -d */ | tr -d /)
COPYFILE_DISABLE=1 tar --no-mac-metadata --no-xattrs -czf - --exclude target --exclude target-ebpf lab "$@" |
  gcloud compute ssh "$NAME" --project="$PROJECT" --zone="$ZONE" --quiet --verbosity=error \
    --command='mkdir -p ~/code && tar -xzf - -C ~/code'
