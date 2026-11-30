# Sourced by the chapter 14 scripts inside a lab VM: what rnet needs to
# know about the VM's NIC on Google Cloud, read from the VM itself.
#   IF      the NIC (ens4)           DRIVER  gve or virtio_net
#   MAC     the NIC's MAC: rnet sends from it, frames for the alias carry it
#   GW      the gateway, GWMAC its MAC (the only host that answers ARP)
#   ALIAS   the alias IP that rnet owns (code/lab/alias-ip.sh add + own)
#   XDPMODE native on gve, skb (generic XDP) on virtio_net
IF=${IF:-$(ip -4 route show default | awk '{print $5; exit}')}
DRIVER=$(ethtool -i "$IF" | sed -n 's/^driver: //p')
MAC=$(cat /sys/class/net/"$IF"/address)
MTU=$(cat /sys/class/net/"$IF"/mtu)
GW=$(ip -4 route show default | awk '{print $3; exit}')
ping -c 1 -W 1 "$GW" >/dev/null 2>&1 || true
GWMAC=$(ip neigh show "$GW" dev "$IF" | awk '{print $3; exit}')
MD=http://169.254.169.254/computeMetadata/v1/instance/network-interfaces/0
ALIAS=${ALIAS:-$(curl -s -H Metadata-Flavor:Google "$MD/ip-aliases/0" |
  cut -d/ -f1)}
case $DRIVER in gve) XDPMODE=native ;; *) XDPMODE=skb ;; esac
# rnet's options for the alias on this NIC: a /32 like the kernel's own
# address, every packet to the gateway's MAC, no ARP.
RNET_NET="--ip $ALIAS --prefix 32 --gw $GW --gw-mac $GWMAC --mac $MAC \
--mtu $MTU"
