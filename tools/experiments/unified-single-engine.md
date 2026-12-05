# Single clash-rs fixed SOCKS5 outlet proof

Test-only change against ibigbug/clash-rs commit `2f62452678211746348b97e72fee0e78b8dc1b40`, the Nexus runtime's existing pinned source. No deployment/configuration changes.

- `clash-rs-fixed-outbound.patch`: opt-in, loopback-only SOCKS listener `fixed-outbound: NAME`. It resolves a static concrete SOCKS5 leaf, captures the exact handler per accepted stream/UDP association, and never uses the default dispatcher fallback for a fixed binding. Other listener types and unbound SOCKS remain unchanged. Invalid/missing mappings do not open routing to anything; UDP-incapable mappings reject UDP. Including the binding in equality/hash ensures changes cause listener replacement rather than silently retaining the old listener.
- `unified_clash_single_engine_e2e.py`: actual one-child process harness against a passed executable. Same literal loopback destination for A and B; TCP reads payload (does not treat successful SOCKS handshake as success); UDP reads response bytes and validates address. Asserts markers, missing/unsupported destinations, disabled outlet behavior, and zero direct sentinel traffic under an explicitly DIRECT default rule. All application traffic and endpoints are confined to loopback.

Validate against an independently obtained clean source checkout:

```sh
git apply --check --whitespace=error /path/to/clash-rs-fixed-outbound.patch
git apply /path/to/clash-rs-fixed-outbound.patch
# Build with the same features/target used by Nexus tools/build-clash-rs.sh.
python3 /path/to/unified_clash_single_engine_e2e.py --clash /path/to/built/clash-rs
```

Per-connection binding intentionally does not allow fixed groups, provider-fed names or arbitrary proxy protocols at this proof stage. DNS rules, imported subscriptions, config-reload lifecycle for entire route plans, and Android remain separate gates. Endpoint aliases can be avoided by generating unique leaf names/ports from a single trusted plan, and by switching the Nexus plan only after end-to-end verification of new listeners.

The stand-alone engine passed Linux CI (47562193409). The separate integration experiment builds Nexus and the patched engine from this checkout and runs both fixtures. In the Nexus test, the explicit SOCKS ingress verifies TCP only: dry preview does not activate, one PID owns both listeners, an outlet outage leaves the other healthy, loss of the engine does not silently fall back, and explicit disable restores the previous direct route. The mocked SOCKS leaves return distinct payloads. The capability flag checks code compatibility, not binary authenticity; the CI builds the executable from pinned source. The engine-only test is still responsible for same-literal-destination TCP and UDP; the integrated test does not imply Android/TUN UDP or subscription support. No workflow or code here deploys an engine or changes any defaults.
