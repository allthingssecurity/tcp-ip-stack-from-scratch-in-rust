#!/bin/sh
# Change a lab VM's machine type, e.g. to e2-standard-2 (8 GB) for a build
# or measuring session and back to the free e2-micro afterwards. The disk is
# kept; the VM reboots (so /tmp is emptied), and its external IP may change.
# Usage: ./resize.sh NAME MACHINE
set -e
. "$(dirname "$0")/env.sh"
U="usage: resize.sh NAME MACHINE"
NAME=${1:?$U}; TYPE=${2:?$U}
G="--project=$PROJECT --zone=$ZONE"
gcloud compute instances stop "$NAME" $G --quiet
gcloud compute instances set-machine-type "$NAME" $G --machine-type="$TYPE"
gcloud compute instances start "$NAME" $G --quiet
"$(dirname "$0")/wait.sh" "$NAME"
