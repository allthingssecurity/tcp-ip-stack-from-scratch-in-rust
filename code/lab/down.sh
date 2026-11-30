#!/bin/sh
# Delete lab VMs so they stop costing money.  Usage: ./down.sh NAME...
. "$(dirname "$0")/env.sh"
[ $# -gt 0 ] || { echo "usage: down.sh NAME..."; exit 1; }
gcloud compute instances delete "$@" --project="$PROJECT" --zone="$ZONE" --quiet
gcloud compute instances list --project="$PROJECT"
