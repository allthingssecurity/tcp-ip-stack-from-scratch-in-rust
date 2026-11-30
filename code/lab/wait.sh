#!/bin/sh
# Wait until a new VM accepts SSH (booting takes about half a minute).
# Usage: ./wait.sh NAME
. "$(dirname "$0")/env.sh"
NAME=${1:?usage: wait.sh NAME}
for i in $(seq 1 30); do
  if gcloud compute ssh "$NAME" --project="$PROJECT" --zone="$ZONE" --quiet \
       --command=true >/dev/null 2>&1; then echo "$NAME is up"; exit 0; fi
  sleep 5
done
echo "$NAME did not answer SSH"; exit 1
