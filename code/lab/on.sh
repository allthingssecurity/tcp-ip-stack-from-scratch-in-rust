#!/bin/sh
# Run a command on a lab VM.  Usage: ./on.sh NAME 'command'   (no command: log in)
. "$(dirname "$0")/env.sh"
NAME=${1:?usage: on.sh NAME [command]}; shift
if [ $# -eq 0 ]; then
  exec gcloud compute ssh "$NAME" --project="$PROJECT" --zone="$ZONE"
fi
gcloud compute ssh "$NAME" --project="$PROJECT" --zone="$ZONE" \
  --quiet --verbosity=error --command="$*"
