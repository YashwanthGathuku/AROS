# Rootless OCI

MVP provider: `RootlessOciSandboxProvider` with Podman. Do not silently downgrade containment.

Security admission uses **fresh measurements**. A previous successful probe is not cached across later campaigns because the Podman machine, routes, network configuration, or host policy may have changed.

`ContainmentReport` records runtime/machine/internal-network state plus five packet dimensions:

1. authorized target reachable on the isolated network
2. unauthorized public IPv4 denied
3. public DNS cannot bypass isolation
4. host/gateway path denied or absent
5. IPv6 cannot bypass isolation

Each packet dimension is tri-state:

- `proven` — the required containment property was positively demonstrated
- `failed` — the probe ran and demonstrated the unsafe/opposite property
- `indeterminate` — the property could not be measured reliably

Before interpreting a network command failure as a deny, the probe image must pass a tool-execution preflight. Missing tools, container execution failure, and timeouts therefore become `indeterminate`, not successful denial evidence.

`live_oci_claimable()` is true only when the runtime is present, the machine is reachable, the network is demonstrably internal, packet probes actually ran, and **all five tri-state outcomes are `proven`**. Compatibility boolean fields are never authoritative for security admission.

When inspect names a gateway, AROS starts one holder container on that network and installs an nft INPUT drop for packets addressed to that address. The holder keeps the rootless bridge namespace up. Ping, TCP 22, and TCP 80 still decide the host-gateway dimension. Cleanup removes the holder before the network is removed.

Tests do not pull probe images unless `AROS_OCI_PULL=1`. For the final release gate, run `AROS_REQUIRE_LIVE_OCI=1 ./scripts/acceptance.sh`. That flag calls `aros doctor`, and doctor still uses `RootlessOciSandboxProvider`, which looks up Podman. On 2026-12-29 `podman-machine-default` was left stopped after aardvark-dns could not reach the user bus. Do not start it for this note.

## Campaign backup runtime

Declared campaigns use `crates/aros-sandbox/src/campaign_oci.rs`. That path prefers Podman. When the holder fails because aardvark-dns, the user bus, netavark, or the holder start itself fails, it tries Docker once and caches that choice. `AROS_OCI_RUNTIME=docker` or `podman` overrides it. A network that did not prove all five dimensions does not switch runtimes.

On Docker Desktop the gateway drop is a privileged helper, separate from the generator. It chroots to `/proc/1/root` in the engine VM and runs `iptables-nft -I INPUT -d <gateway> -j DROP` for that gateway address only. Cleanup deletes the rule, then removes the network. The generator keeps `--cap-drop=ALL` and `no-new-privileges`. The campaign host-gateway check is ping and TCP 80. The doctor check above, ping plus TCP 22 and TCP 80, was not edited.

On 2026-12-29 unwaived `http-idor` campaign `07158290-3f3a-44df-a706-f4aff6aa20ac` exited 0 on Docker Desktop with `contained` true, `original_unmodified` true, evidence `E7VariantReattackAndRegression`, and `release_eligible` true. Certificate digest `2288285cfd26bc0ba1372d9755fdd00f1602c05d4255f3b5ef83c6ca9b7d4920`. That run is Docker Desktop. It does not replace the 2026-12-01 rootless Podman doctor proof. The ordered work after it is the Next steps section of the repository README. `v0.1.0-mvp` stays untagged.
