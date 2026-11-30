# War stories, chapter 15 (Many cores)

Lab: server tcp-c3 (c3-standard-8, gVNIC `queue-count=8`, DQO queue format, alias 10.128.0.53, primary
10.128.0.51), client tcp-load (n2-highcpu-16, gVNIC, 10.128.0.52); probes on tcp-n2a (n2-standard-4,
`queue-count=4`) and tcp-c3a (c3-standard-4, `queue-count=4`). All spot VMs, kernel 7.0.0-1018-gcp, 2026-11-30.

## 1. The N2 will not tell its RSS key; the C3 will

What happened: `ethtool -x ens4` on the n2-standard-4 says `netlink error: Operation not supported`, and
`ethtool -n` cannot count rules (`ch15-nic-n2-4.txt`). On a c3-standard-4 and on the c3-standard-8 the same
command prints a 128-entry table, a 40-byte key and `toeplitz: on` (`ch15-nic-c3-4.txt`, `ch15-nic-c3.txt`).

Cause (proved in the source): gve gives the RSS key and table sizes only for its DQO queue format
(`gve_set_default_rss_sizes`, gve_adminq.c at v7.0 lines 936-943: `if (!gve_is_gqi(priv))`), or when the device
offers the RSS option. The N2's gVNIC runs GQI-QPL (`queue format 2` in its log), the C3's DQO-RDA (`queue format
3`). With sizes 0, `gve_get_rxfh` returns EOPNOTSUPP. Consequence: rnet can choose source ports for its queue on a
C3 and not on an N2; the chapter moved to a C3. The key is the same on both C3 VMs (`11:89:6f:5e:...`), so it is the
device's, not the driver's random `netdev_rss_key_fill`.

## 2. Three refusals before the first XDP program loads on a C3

What happened: `rnet-xdp attach ens3 ... native` failed with `bpf_link_create ... Operation not supported (os
error 95)`, which says nothing about why. Loading a pass-everything program with `ip link set dev ens3 xdpdrv obj
xdp-pass.o sec xdp` prints the driver's own message, and there were three, one after the other
(`ch15-c3-xdp-refusals.txt`):

    Error: gve: XDP is not supported when HW-GRO is on.
    Error: gve: XDP is not supported for Rx buf len 4096, only 2048 supported.
    Error: gve: XDP load failed: The number of configured RX queues should be equal to ...

Cause: the C3's DQO queues start with hardware GRO on and 4 KiB receive buffers; gve's
`gve_verify_xdp_configuration` (gve_main.c at v7.0 1714-1760) wants 2 KiB buffers and rx = tx <= half the
maximum. The HW-GRO check is in Ubuntu's 7.0.0-1018-gcp kernel but not in v7.0's gve_main.c (a backport; not
traced further). aya reports only the errno from bpf_link_create, not the netlink extack text. Fix:
`nic-setup.sh` turns off rx-gro-hw and sets `rx-buf-len 2048` before `ethtool -L`.

## 3. A reply on the wrong queue is answered with a RST by the wrong stack

What happened: with `--rss-ports off`, 4 stacks x 25 connections to kvring-k on the client: 31 of 100 answered
(`ch15-rconn-off.txt`). Every stack's counters show `tcp_no_socket` and as many `tcp_rst_tx` (22, 44, 34, 38), and
`tcp_retransmits` for the SYNs it repeated.

Cause: the four stacks share one address. The SYN-ACK for a connection that stack 1 opened is hashed by the NIC
to, say, queue 0; stack 0 has no such connection and answers with a RST (RFC 9293 3.10.7.1), which removes the
half-open connection on the server. Stack 1 repeats its SYN after 1 s and the same thing happens again. rconn
computes, for every connection, the queue its replies hash to with rnet's Toeplitz and the NIC's key: every
connection predicted for its own queue was answered (7/7, 10/10, 9/9, 5/5), and none of the others. With
`--rss-ports on`, 1000 of 1000 answered, no RST, no retransmission (`ch15-rconn-on.txt`). The prediction matching
100 out of 100 connections is the proof that rnet's Toeplitz, key order and table lookup are the NIC's.

## 4. The first connections took a second: every zero-copy bind resets gve

What happened: in the first rconn run on the c3-standard-4 (2 queues), the first five connections of queue 1 took
1,002 ms each, the rest under 1 ms (`ch15` scratch run, not kept; the same pattern as chapter 14's story 4).

Cause: each queue's thread binds its own zero-copy socket, and gve reconfigures (link down, link up) at every
bind. Thread 1 bound first and sent SYNs while thread 0's bind took the link down; the SYNs were lost and came
back after the 1 s initial RTO. Fix: rconn's threads wait at a barrier until every socket is open, then
`--delay 3000` (rconn-out.sh). Servers need nothing: their clients wait for the first answer.

## 5. A lab script assumes ens4, and free-vm.sh's disk does not fit a C3

`code/lab/alias-ip.sh own` deletes the guest agent's local route with `dev ens4`; a C3's NIC is `ens3`. On both C3
VMs the agent had not added the route (the setting came first), so it did not matter, but `nic-setup.sh` now
deletes a local route for the alias on whatever the NIC is called. A possible fix: alias-ip.sh could take the
interface from `ip -4 route show default`. Also: `free-vm.sh` always passes `--boot-disk-type=pd-standard`, which
gcloud refuses for C3 (`pd-standard disk type cannot be used by c3-standard-4 machine type`); a later
`--boot-disk-type=pd-balanced` among the extra flags wins, which is what this chapter does.

## 6. One rnet core outruns the client

What happened: with one queue, rhttpd on rnet served 656,020 requests/s (median of 3) on CPU 0, at 1.54 us of
the server's CPU per request, while wrk with 16 threads on the n2-highcpu-16 used 6.38 of its 16 CPUs
(`ch15-http-1-rnet-*.txt`). With four queues the server reached 1.36 million requests/s and the client was at
14.5 of 16 CPUs, its busiest CPUs at 100%: from two queues on, wrk and the client's kernel TCP are the limit, not
rnet. A bigger client was not possible: the project's quota is 32 vCPUs in all regions, and the four writing VMs,
the server and the client use all of them. The pipelined runs (h2load --h1 -m 16, `ch15-h2-*`,
`ch15-scaling-h2-summary.txt`) cut the client's cost per request: rnet 1,656,691 / 3,507,311 / 4,968,620 /
6,196,598 requests/s on 1-4 queues at 0.57-0.65 us each, the client at most 10.6 of 16 CPUs (busiest 75-77%), the
server's N CPUs 100% busy. They are the scaling measurement; the wrk table stays as the one-request-at-a-time view.
The first trial at four queues (wrk, 1,356,966 requests/s, client 14.56 of 16 CPUs) was in a scratch file and is not
kept; the recorded runs repeat it.

## 7. A core that never sleeps is not a full core

What happened: under wrk with four queues every rnet CPU was 100% busy at about 340k requests/s each, half of
what one queue served on one CPU (656k at 100%). CPU per request doubled from 1.54 to about 3 us.

Cause: rnet's loop sleeps in poll(2) only when no frame is waiting; at 340k requests/s on a core, a frame is
nearly always waiting, so the core never sleeps, but each turn handles fewer frames and pays its poll(2) and its
sendto(2) kick for them (frames per batch in the xsk counters of `ch15-http-N-rnet-*-server.txt`: 186-190 at one queue, 47-55 at two,
22-31 at three, 15-23 at four; sendto(2) kicks per frame sent 0.005 at one queue, 0.043-0.068 at four). A busy rnet core
says only that work arrives faster than the core sleeps, not that it has no room left. Measure capacity by
throughput at saturation, not by the CPU column.
