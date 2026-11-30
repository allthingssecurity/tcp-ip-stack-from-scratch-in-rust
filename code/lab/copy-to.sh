#!/bin/sh
# Copy files or folders to a lab VM's home folder.
# Usage: ./copy-to.sh NAME PATH...
. "$(dirname "$0")/env.sh"
NAME=${1:?usage: copy-to.sh NAME PATH...}; shift
exec gcloud compute scp --project="$PROJECT" --zone="$ZONE" --quiet \
  --recurse "$@" "$NAME":~/
