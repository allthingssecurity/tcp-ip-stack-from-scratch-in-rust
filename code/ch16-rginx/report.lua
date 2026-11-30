-- Chapter 16: one parseable line at the end of a wrk or wrk2 run, with
-- the percentiles wrk's --latency does not print (99.9) and the errors.
-- Latencies in microseconds.
done = function(summary, latency, requests)
  local s = summary.duration / 1e6
  local e = summary.errors
  io.write(string.format(
    "== result requests %d secs %.3f rps %.1f p50 %d p99 %d p999 %d " ..
    "max %d errors connect %d read %d write %d status %d timeout %d\n",
    summary.requests, s, summary.requests / s,
    latency:percentile(50), latency:percentile(99),
    latency:percentile(99.9), latency.max,
    e.connect, e.read, e.write, e.status, e.timeout))
end
