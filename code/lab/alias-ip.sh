#!/bin/sh
# Give a lab VM a second IPv4 address that our stack (rnet) will own on the
# VM's real NIC (chapters 14-16). Google Cloud routes an alias IP range to
# the VM; the guest agent then adds a "local" route so the kernel answers
# for it. With `own`, this script also stops that, so frames for the alias
# reach the NIC (and our XDP program) with the kernel staying silent.
#
# Usage: ./alias-ip.sh NAME add [IP]   add IP/32 (default: let Google pick)
#        ./alias-ip.sh NAME own [IP]   tell the guest agent to leave the
#                                      alias alone and drop its local route
#        ./alias-ip.sh NAME remove     remove all alias ranges from nic0
#        ./alias-ip.sh NAME firewall CLIENT   narrow ingress rule: only
#                                      CLIENT's internal IP may reach NAME
#        ./alias-ip.sh NAME nofirewall
set -e
. "$(dirname "$0")/env.sh"
U="usage: alias-ip.sh NAME add|own|remove|firewall|nofirewall [ARG]"
NAME=${1:?$U}; CMD=${2:?$U}; ARG=$3
G="--project=$PROJECT --zone=$ZONE"
alias_of() {
  gcloud compute instances describe "$NAME" $G \
    --format='value(networkInterfaces[0].aliasIpRanges[0].ipCidrRange)' | cut -d/ -f1
}
case $CMD in
add)
  gcloud compute instances network-interfaces update "$NAME" $G \
    --network-interface=nic0 --aliases="${ARG:+$ARG}/32"
  echo "alias: $(alias_of)" ;;
own)
  IP=${ARG:-$(alias_of)}
  # The guest agent reads /etc/default/instance_configs.cfg; ip_aliases =
  # false makes it stop adding (and re-adding) local routes for aliases.
  "$(dirname "$0")/on.sh" "$NAME" "
    sudo sh -c 'grep -q \"^ip_aliases\" /etc/default/instance_configs.cfg 2>/dev/null ||
      printf \"[IpForwarding]\nip_aliases = false\n\" >> /etc/default/instance_configs.cfg'
    sudo systemctl restart google-guest-agent
    sleep 5
    sudo ip route del local $IP/32 table local 2>/dev/null || true
    ip route show table local | grep $IP || echo 'no local route for $IP: the kernel does not own it'" ;;
remove)
  gcloud compute instances network-interfaces update "$NAME" $G \
    --network-interface=nic0 --aliases="" ;;
firewall)
  C=${ARG:?client VM name}
  CIP=$(gcloud compute instances describe "$C" $G --format='value(networkInterfaces[0].networkIP)')
  gcloud compute instances add-tags "$NAME" $G --tags=rnet-lab
  gcloud compute firewall-rules create rnet-lab-from-client --project="$PROJECT" \
    --network=default --direction=INGRESS --target-tags=rnet-lab \
    --source-ranges="$CIP/32" --allow=icmp,tcp:7000-7999,udp:7000-7999 ;;
nofirewall)
  gcloud compute firewall-rules delete rnet-lab-from-client --project="$PROJECT" --quiet
  gcloud compute instances remove-tags "$NAME" $G --tags=rnet-lab ;;
*) echo "$U"; exit 1 ;;
esac
