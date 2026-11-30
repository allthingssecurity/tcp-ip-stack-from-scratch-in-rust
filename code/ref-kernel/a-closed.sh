#!/bin/sh
# Reference a2: a SYN to a port nobody listens on.
. "$(dirname "$0")/netns.sh"
ns_up
cap a-closed a va 0 tcp
say ip netns exec a reftool.py connect $B 5009 syn
ip netns exec a $TOOL connect $B 5009 syn
cap_stop
show a-closed
nstat_show b
ns_down
