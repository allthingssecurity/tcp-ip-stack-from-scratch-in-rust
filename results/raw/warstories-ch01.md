# War stories, chapter 1 and the kernel reference captures

## 1. `ss -tin` says the connection has no timestamps and no SACK

What happened: the first `ss -tin` of curl's download from nginx (results/raw/ch01-curl.txt, an earlier run)
started with `cubic wscale:10,10 ...`, while every `ss -tino` in the reference runs started with
`ts sack cubic wscale:10,10`. For a moment it looked as if the second connection had lost its options.

Evidence: a capture of the SYNs of the same rate-limited curl shows `options [mss 1460,sackOK,TS val ... ecr
0,nop,wscale 10]` both ways. One connection, four ways of asking (probe run on tcp2, 2026-11-29 13:14 UTC):

```
-tin     cubic wscale:10,10 rto:201 rtt:0.036/0
-tino    ts sack cubic wscale:10,10 rto:201 rtt
-ti      cubic wscale:10,10 rto:201 rtt:0.036/0
-tie     ts sack cubic wscale:10,10 rto:201 rtt
```

Cause: Ubuntu 24.04's `ss` (iproute2 6.1.0) prints the `ts`, `sack` and `ecn` flags only when `-o` or `-e` is
given. The kernel had negotiated both options. The final ch01-curl.txt shows `-tino` and `-tin` side by side; every
script in this book uses `ss -tino`.

## 2. A SYN with nobody answering: 11 SYNs, not 7

What happened: facts.md lists `TCP_SYN_RETRIES 6` and the 6.5 linear timeouts (1 s five times, then backoff), so I
expected 7 SYNs over about 11 s. results/raw/ref-a-synretry.txt has 11 SYNs over 68.2 s and a connect() that fails
with ETIMEDOUT after 133.7 s.

Evidence: gaps 1.050, 1.024, 1.024, 1.024, 1.024, 2.048, 4.032, 8.320, 16.384, 32.256 s; `tcp_syn_retries = 6`,
`tcp_syn_linear_timeouts = 4`.

Cause: for a SYN, `tcp_syn_retries` sets a time budget, not a count of retransmissions. ip-sysctl.rst gives the
budget for the defaults: "67seconds (with tcp_syn_linear_timeouts = 4) till the last retransmission" and a final
timeout "after 131seconds" (facts.md 2.2). The linear 1 s timeouts at the start fit more
retransmissions into it: 10 instead of 6. Measured: last SYN at +68.2 s, ETIMEDOUT at +133.7 s. The ".024" in the
gaps is timer granularity.

## 3. A zero-window probe that gets no answer

What happened: in results/raw/ref-d-zerowin.txt the sender's probes leave at gaps of 0.216, 0.432, 0.880, 1.728,
3.456 and 6.912 s, and the receiver answers each one with `ack 117881, win 0`, except the second.

Evidence: probe at 1795957196.902918 answered at .902981; probe at 1795957197.334900 (0.432 s later) has no
answer; probe at 1795957198.214945 answered at once.

Cause (consistent with the source, not traced): the probe carries SND.UNA - 1, an old sequence number, so the
receiver treats it as an out-of-window segment and answers with a duplicate ACK, rate limited per socket by
`tcp_invalid_ratelimit` (500 ms, ref-sysctl.txt). The second probe came 432 ms after the last answer. The sender
does not care: it keeps doubling the interval either way. rnet's receiver (chapter 9) must not depend on answering
every probe, and rnet's tests must not expect one answer per probe from Linux.

## 4. bpftrace refuses the cost script

What happened: cost.sh's first version counted nginx's system calls and wrk's system calls with two
`tracepoint:syscalls:sys_enter_*` blocks. bpftrace 0.20.2 stopped with "Your program is trying to generate more than
734 BPF programs, which exceeds the current limit of 512."

Cause and fix: each wildcard expands to one program per system call (about 370), so two of them exceed the limit.
One block with `/comm == "nginx" || comm == "wrk"/` keyed by `[comm, probe]` stays under it.
`__netif_receive_skb_core` is not traceable on this kernel (bpftrace warns that it is inlined or notrace), so the
count uses `ip_rcv` and `net_rx_action` instead.
