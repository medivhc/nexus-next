# R57 repeatable diagnosis (disposable network namespaces only)

Do not replace the existing R57 acceptance gate or change its 1s threshold. This opt-in fixture keeps relay available while running only R57, logs the actual exec connection's stable process-local ID/path snapshot, and on failure prints a bounded tail of data-PTO decisions/path state. The noq driver span links those PTO events with the same stable ID. It does not capture payload, credentials, or real user paths; never enable the fixture trace on production devices. Timing instrumentation may perturb measurements, so compare with original uninstrumented fixture. This is evidence gathering, not a fix.

Build `cargo build --locked -p nexus-cli --bin nexus` and `cargo build --locked -p nexus-fabric-iroh --example local_relay`. On the isolated Linux CI/netns host, run separately:

```sh
for link in link1 link2; do
  for run in 1 2 3; do
    sudo python3 tools/multipath_check.py --require --only failover --r57-diagnostic --r57-first-cut "$link" --rate1 20 --rate2 20 --record "/tmp/r57-$link-$run.json"
  done
done
```

Each run is an independent fixture; preserve failures and successful results, never accept a failure because another run passed. Also repeat with original 20ms RTT (`--delay-ms 20`) if latency case failed. Failure evidence includes both endpoint-local stable IDs, selected path snapshot, data PTO count/in-flight/oldest unacked age and alternative validation/CID/status/abandonment, and bounded recent trace. A path snapshot is a point-in-time observation and cannot identify the selected path at later cut; if no PTO event is captured, inspect earliest-unacked timer transitions. Existing diagnostic path events may lag; the exec snapshot and PTO trace improve attribution but do not prove all states or exact root cause.
