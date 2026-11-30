#!/bin/sh
# Create a lab VM.  The defaults stay inside Google's always-free tier:
# one e2-micro with a standard (not balanced or SSD) disk of at most 30 GB.
# Usage: ./free-vm.sh NAME [MACHINE [GCLOUD-FLAGS...]]
#   MACHINE e2-standard-2 makes a measuring VM (not free: see chapter 2).
#   Extra flags go to `gcloud compute instances create`, for example the
#   AF_XDP server of chapters 14-16, which needs Google's gVNIC driver:
#   ./free-vm.sh tcp-n2 n2-standard-2 --network-interface=nic-type=GVNIC
set -e
. "$(dirname "$0")/env.sh"
NAME=${1:?usage: free-vm.sh NAME [MACHINE [GCLOUD-FLAGS...]]}
MACHINE=${2:-e2-micro}
shift; [ $# -gt 0 ] && shift
# The newer families (C3, C4, N4) take only balanced or SSD disks.
case $MACHINE in
  c3-*|c3d-*|c4-*|c4a-*|c4d-*|n4-*) DISK=${DISK:-pd-balanced} ;;
  *) DISK=${DISK:-pd-standard} ;;
esac
gcloud compute instances create "$NAME" --project="$PROJECT" --zone="$ZONE" \
  --machine-type="$MACHINE" \
  --image-family="$IMAGE_FAMILY" --image-project="$IMAGE_PROJECT" \
  --boot-disk-size=30GB --boot-disk-type="$DISK" "$@"
