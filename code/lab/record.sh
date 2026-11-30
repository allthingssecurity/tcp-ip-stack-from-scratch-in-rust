#!/bin/sh
# Run a command on a lab VM and save its output for the book: the first
# line names the VM, its machine type, kernel and the date; the project id
# and the login name are replaced by my-project and user.
# Usage: ./record.sh NAME OUTFILE 'command'
#   (OUTFILE "-" prints to the terminal only)
. "$(dirname "$0")/env.sh"
U="usage: record.sh NAME OUTFILE command"
NAME=${1:?$U}; OUT=${2:?$U}; shift 2
MT=$(gcloud compute instances describe "$NAME" --project="$PROJECT" \
  --zone="$ZONE" --format='value(machineType.basename())')
ME=$(id -un)
HDR="echo \"# VM $NAME, $MT, kernel \$(uname -r), \$(date -u '+%Y-%m-%d %H:%M UTC')\""
gcloud compute ssh "$NAME" --project="$PROJECT" --zone="$ZONE" --quiet \
  --verbosity=error --command="$HDR; $*" 2>&1 | grep -v "^Using private SSH key" |
  sed -e "s/$PROJECT/my-project/g" -e "s/$ME/user/g" \
      -e "s/$(echo "$ME" | tr 'A-Z' 'a-z')/user/g" |
  if [ "$OUT" = - ]; then cat; else tee "$OUT"; fi
