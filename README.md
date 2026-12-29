# AROS

Autonomous Adversarial Research OS.

AROS is a locally runnable, model- and harness-independent platform for
explicitly authorized local and sandbox security research. Rust decides
what may run. Python may suggest a hypothesis. A language model never
authorizes a tool, never declares a finding, and never opens a target.

This repository is the lab and the control plane for that work. The lab
is on `main`. It is not a `v0.1.0-mvp` release. One unwaived `http-idor`
campaign has run on Docker Desktop, and the engine admitted the generator
only after that network's five packet probes were proven. That run is
not the 2026-12-01 rootless Podman proof, and `scripts/acceptance.sh`
was not re-run for it. Do not tag.

The ledger for every status claim is
[`docs/BUILD_STATUS.md`](docs/BUILD_STATUS.md). The binding specification
is [`docs/AROS_MVP_SPEC.md`](docs/AROS_MVP_SPEC.md).

## Two ways to start the same engine

There is one engine and two front doors.

**Red team.** `aros campaign run` points a class campaign at a local tree
you already have. The run snapshots the tree, maps the surface, states a
hypothesis, experiments, and keeps a result only when the evidence ladder
supports it. A separate `aros-verifier` process has to reproduce the
result before evidence can pass E3. The original tree is not modified.
The patched copy, the re-attack, and the regression check are part of the
same campaign when the fixture path reaches them.

**Bounty hunter.** `aros campaign hunt` starts from a program file, not
from a campaign name. The file may name only a local directory or a
loopback address. A public name, a public address, or a URL is rejected.
An out-of-scope path wins over an in-scope path. On an in-scope tree the
hunt asks the existing planner which of the same class campaigns the tree
actually justifies, then runs those. A report draft is written only after
an independent reproduction at E4 or higher, and only when that level also
meets the program minimum. `submitted` stays false. AROS does not send the
draft and does not grant safe harbor.

A hunt is the red-team catalog plus a scope check, a stop rule, and an
unsent report. Research:
[`docs/research/bug-bounty-hunter.md`](docs/research/bug-bounty-hunter.md).
Decision: [ADR-0009](docs/architecture/adr/0009-bounty-scope-stays-local.md).

## Research lifecycle

Understand, model, hypothesize, experiment, observe, falsify, adapt,
chain, prove, independently reproduce, minimize, remediate, re-attack,
regression, learn.

A hypothesis is not a finding. A waived host run is not containment. A
five-probe Podman report is not a campaign. A campaign that cannot show
containment fails closed.

## Security invariants

These are non-negotiable. The implementation must not weaken them to make
a test pass.

1. No authority inside the LLM.
2. Dangerous operations go through deterministic policy enforcement.
3. Default-deny network scope.
4. Target data is untrusted data, never privileged instructions.
5. No vulnerability without falsifiable evidence.
6. Attacker and verifier reasoning contexts stay independent.
7. No remediation is accepted without a re-attack.
8. Original targets are never automatically modified.
9. Campaign execution fails closed when containment cannot be shown.
10. Public Internet targets are outside AROS v0.1.

## Architecture

```text
aros (CLI) → arosd (trusted Rust) → typed Protobuf IPC → Python research worker
                                      ↓
                               rootless OCI sandbox
                                      ↓
                          local fixtures / authorized targets
```

| Plane | Owner | What it may do |
|---|---|---|
| Control | Rust (`aros-cli`, `arosd`, `aros-core`, `aros-policy`, `aros-sandbox`, `aros-evidence`, `aros-store`) | Authorize, broker tools, enforce policy, snapshot, record evidence, run the campaign |
| Research | Python (`python/aros_research`) | Select a skill, propose a hypothesis, reorder a plan. Rust still authorizes every run |
| Persistence | SQLite + content-addressed files | Campaigns, ledgers, graphs, harness bytes |
| Sandbox | Rootless OCI through `SandboxProvider` | The only place an unwaived campaign may execute a generator |
| Content | `campaign-loader/` JSON | Campaign contracts. Not a second runtime |

[`docs/TECH_STACK.md`](docs/TECH_STACK.md) is the runtime and language
ownership note. ADR-0001 records the Rust/Python split. There is no Go
control plane and no plan to fold the trusted core into Python.

The independent verifier is the binary `aros-verifier`. E4 exists only
when that process copies a byte-identical target, replays the experiment
itself, and checks that the source tree did not change. There is no
in-process fallback. If the binary cannot be found, the campaign stops
at E3 with `INDEPENDENT_VERIFIER_UNAVAILABLE`.

## What is built

| Surface | Status | Where |
|---|---|---|
| Policy gate, default deny, explicit roots and ports | Built | `crates/aros-policy` |
| Campaign engine, evidence ladder, ledger, graph | Built | `crates/aros-core`, `crates/aros-evidence`, `crates/aros-store` |
| Class campaigns for local HTTP and parser labs | Built | [`campaign-loader/classes/`](campaign-loader/classes/README.md) |
| Declared campaign loader | Built | `aros campaign run --spec FILE --target CHECKOUT` |
| Bounty scope, hunt order, unsent report draft | Built for local assets | `aros campaign hunt` |
| Rootless OCI probe and gateway drop | Built and proven once on this host | `crates/aros-sandbox/src/oci.rs`, commit `04725de` |
| Contained generator execution | One unwaived `http-idor` run on Docker Desktop, 2026-12-29 | `CampaignOciTarget::exec_generator` |
| Operator pages | Static. Not a live console | `ui/index.html`, `board.html`, `provider.html`, `evidence-report.html` |
| Optional Grok, Bumblebee, Numbat plans | Contracts and fail-closed runners. Binaries were not started | [`docs/EXTERNAL_PROVIDER_INTEGRATIONS.md`](docs/EXTERNAL_PROVIDER_INTEGRATIONS.md) |

The class catalog currently includes authorization and missing-session
checks, path escape, fourteen MST-wi metamorphic relations
(`http-mr-cookie-drop` through `http-mr-extra-slash` and
`http-mr-missing-prefix`), a hostile-stdin crash, a consume-once replay,
mutational fuzz, a longer crash search, a KLEE campaign that fail-closes
without bitcode, and a printable-ASCII property check. Sixty-two of the
76 MST-wi relations are not in the catalog. A new relation is added only
when a vulnerable fixture breaks and the patched twin holds.

Python `apply_failure_memory` may drop a `TOOL_GAP` and move
`EXPERIMENT_INADEQUATE` first. It does not add a campaign id.
`next_hypothesis` records why a skill was selected (`named skill`, or
`most required facts among applicable skills, then lowest skill id`).
A methodology card is four fields and has no evidence level. An
`Assumption:` line is at most three safe tokens. It does not change a
bind.

## How to run the red-team lab

Linux or WSL is the containment host. On Windows the trusted-core tests
run, and an unwaived campaign fail-closes while Podman is down.

```bash
./scripts/bootstrap.sh
./scripts/doctor.sh
cargo test --workspace
./scripts/acceptance.sh
```

Windows, from the repository root:

```powershell
cargo test --workspace
python -m pytest python
```

`python3` on this Windows PC is the Microsoft Store alias and exits
9009. `scripts/acceptance.sh` tries `python3`, then `python`, and requires
3.11 or newer. The measured runs used `python` 3.14.8.

Start the vulnerable authz fixture, then point a campaign at it. The
fixture listens on `SECURITY_FIXTURE_PORT`, default `18080`.

```powershell
$env:SECURITY_FIXTURE_PORT = "18090"
python fixtures/vulnerable/authz/server.py
```

In another shell, an unwaived run must refuse while containment is not
demonstrated:

```powershell
cargo run -p aros-cli -- campaign run --fixture fixtures/vulnerable/authz --kind authz --work data/work --port 18090
```

On 2026-12-29 that command exited 1 and printed
`OCI containment is not demonstrated on this host; refusing to mint a synthetic sandbox identity`.

A waived host lab is explicit and is not a contained result:

```powershell
cargo run -p aros-cli -- campaign run --fixture fixtures/vulnerable/authz --kind authz --work data/work --port 18090 --operator-waive-containment
```

That run, with the fixture answering `GET /health` with 200, exited 0.
Campaign `edb89ec5-964b-4926-8b1a-6ada05c45ba4` was `verified`, state
`RegressionProtected`, evidence `E7VariantReattackAndRegression`,
`live_reattack_confirmed` true, `verifier_isolated` true, `contained`
false. The original digest was
`d1e7f67e01524a5257d148f9c630c7b085ef5fda9eddb9be72326ac2a405b36b`
before and after.

`scripts/demo.sh` without an argument exits 2 and prints the containment
refusal. `scripts/demo.sh --operator-waive-containment` starts the same
fixture and runs `aros demo`. That waiver is the same kind of host lab.

Other red-team commands:

```text
aros doctor
aros target profile path/to/app
aros campaign map --target path/to/app --out data/work/surface.json
aros campaign plan --target path/to/app --work data/plan-work --pack http
aros campaign gate --target path/to/app --work data/gate-work --pack http
aros campaign run --spec campaign-loader/classes/http-idor.campaign.json --target path/to/app --twin path/to/patched --work data/work
aros campaign claim --target path/to/app
```

`gate` fails if a class is verified or if containment cannot be shown.
`claim` accepts only one `Oracle:` line of a fixed shape. Instructions in
`INVARIANT.md` do not become a bind.

Declared campaigns load
[`campaign-loader/campaign.schema.json`](campaign-loader/campaign.schema.json).
The dycrpt files are pinned to
[dycrpt@e4e200a](https://github.com/YashwanthGathuku/dycrpt). Both unwaived
runs on this Windows host stopped before a container because the pin's
toolchain is `stable-x86_64-pc-windows-gnu`, which is not a Linux triple.
`contained` stayed false and the original digest stayed
`1fbac7e341edb95b368ef142f0e63c677e4aaaf252a06182bcecb56a50c6ad04`.
A waived skipped-key hold (`BOUNDED_OK`, level E2) is not a vulnerability
and is not that contained run.

Do not copy harnesses into the target repository. The catalog harness
stays in `campaign-loader/harnesses/`.

## How to run a local bounty rehearsal

```text
aros campaign hunt --scope program.json --target path/to/local/tree --work data/bounty-work
aros campaign board --work data/bounty-work
```

`program.json` names the program id, the disclosure mode, the program's
own safe-harbor claim, and local or loopback assets. Hazardous activities
stay forbidden: denial of service, social engineering, physical access,
production modification, and excessive data access. The file cannot permit
them. The board is a local journal. It does not start a hunt and it does
not send a draft.

`scripts/foreign_vampi_smoke.sh` clones VAmPI, profiles it, and plans an
HTTP pack. The recorded run exited 0 on revision
`9d79f9dc3cdab2ed27028d52586bf2368cff3aa6`, scanned 22 files, and included
`http-mr-extra-slash` in the plan. No live request was sent and no
vulnerability was claimed.

## Operator pages

| Page | How it is produced | What it is |
|---|---|---|
| `ui/index.html` | `arosd` serves it at `GET /` | Daemon intake. Execution stays blocked until policy and containment admit it |
| `board.html` | `aros campaign board --work DIR` | Hunt journal already stored on disk |
| `provider.html` | `aros campaign providers --work DIR` | The first telemetry rows. A row is not a finding and not policy enforcement |
| `evidence-report.html` | Written under the work root of a declared campaign | Readable claim report |

None of these watches a campaign while it runs. A live console is later.
Detail: [UI](docs/research/session-2026-11-10.md#ui).

## Containment

An unwaived campaign runs inside an internal network, and the generator
starts only after that network's five probes are proven on that run. The
preferred runtime is rootless Podman. Commit `04725de` installs an nft
drop for the inspected gateway before the Podman probe. The probe text
was not weakened.

If the Podman holder cannot start because aardvark-dns, the user bus,
netavark, or the holder itself fails, the campaign path tries Docker
once and keeps that choice for the process. `AROS_OCI_RUNTIME=docker`
selects Docker immediately. `AROS_OCI_RUNTIME=podman` stays on Podman.
A report that missed any of the five dimensions does not switch
runtimes. `aros doctor` and the live half of `scripts/acceptance.sh`
still measure Podman through `RootlessOciSandboxProvider`. They do not
read the Docker campaign result.

On 2026-12-01, Git bash ran `scripts/acceptance.sh` with
`AROS_REQUIRE_LIVE_OCI=1`, `CARGO_BUILD_JOBS=1`, and
`RUST_TEST_THREADS=1`. The log spans 3718.43s. The script printed that all
five packet dimensions were Proven, including `host_gateway_probe`, after
a drop for gateway `10.89.2.1`, and exited 0. The first
`cargo test --workspace` in that run passed 238 tests and failed 0.
pytest passed 32 in 7.93s. Podman printed Go out-of-memory traces during
`aros-core`; that package still finished 149 passed and 0 failed. No
campaign entered `exec_generator` during that run.

On 2026-12-29 the generator was entered for a different runtime. Podman
6.1.0 on `podman-machine-default` refused the holder start: aardvark-dns
could not connect to the user scope bus. That machine was left stopped.
The same unwaived command then ran with `AROS_OCI_RUNTIME=docker`:

```
aros campaign run --spec campaign-loader/classes/http-idor.campaign.json --target fixtures/vulnerable/authz --twin fixtures/patched/authz
```

No waiver flag was passed. Docker Desktop created each `--internal`
network. A privileged helper, separate from the generator, installed
`iptables-nft -I INPUT -d <gateway> -j DROP` inside the engine VM for
that gateway address only. The generator containers kept
`--cap-drop=ALL` and `no-new-privileges`. The campaign path then proved
target reachability, denied external egress, denied DNS bypass, a denied
host gateway (ping and TCP 80), and denied IPv6. `exec_on_network`
returns only when all five are proven. The process exited 0.

| Field | Value |
|---|---|
| `campaign_id` | `07158290-3f3a-44df-a706-f4aff6aa20ac` |
| `state` | `RegressionProtected` |
| `evidence_level` | `E7VariantReattackAndRegression` |
| `contained` | true |
| `original_unmodified` | true |
| `original_digest` | `d1e7f67e01524a5257d148f9c630c7b085ef5fda9eddb9be72326ac2a405b36b` (unchanged after the run) |
| `independent_reproduced` | true |
| `twin_holds` | true |
| `variant_holds` | true |
| `required_evidence_met` | true |
| `release_eligible` | true |
| `limits` | empty |
| `harness_digest` | `a3fa8866b347a645d234f09ee970e759908799f3da82320ae961839e447e6683` |
| `ledger_head` | `8573270bfcecf1d503c87e6e91240b02b5fc9b036da69b89a5e9ecea830f182e` |
| `ledger_events` | 8 |
| certificate digest | `2288285cfd26bc0ba1372d9755fdd00f1602c05d4255f3b5ef83c6ca9b7d4920` |

Docker Desktop is not rootless Podman. The 2026-12-01 measurement stays
the rootless Podman record. `v0.1.0-mvp` stays untagged.
`scripts/acceptance.sh` was not re-run for this campaign. The class file
requires E2; the run reached E7.

An earlier live-flag run on tree `0fcfad2` exited 1 because gateway
`10.89.1.1` answered ping. That failure is why the drop exists.

The Podman machine was later stopped. A later `podman machine start`
exited 2 with `cannot allocate memory`. On 2026-12-29, after the
aardvark-dns denial, `podman-machine-default` was terminated and left
Stopped. Ubuntu and Docker Desktop were left running. Do not treat a
stopped machine as a policy deny. An earlier `podman info` to
`127.0.0.1:53209` failed because nothing was listening.

## What the 2026-12-29 change does

The campaign code is `crates/aros-sandbox/src/campaign_oci.rs`, commit
`fba94e5`. `crates/aros-sandbox/src/oci.rs` was not edited. The doctor
probes, including ping plus TCP 22 and TCP 80, are unchanged.

- A Windows canonical path begins with `\\?\`. That prefix is removed
  before the bind string is built, so the drive colon is the volume
  separator Podman and Docker already understand.
- The campaign runtime prefers Podman when `podman info` succeeds. An
  aardvark-dns, user-bus, netavark, or holder-start error selects Docker
  for the rest of the process. `AROS_OCI_RUNTIME` overrides that choice.
- Docker image presence is `docker image inspect`. Podman still uses
  `podman image exists`.
- On Docker, a privileged helper, separate from the generator, runs
  `iptables-nft -I INPUT -d <gateway> -j DROP` by chrooting to
  `/proc/1/root` in the Docker Desktop VM. The rule matches that gateway
  address only and is deleted when the network is removed.
- The generator container keeps `--cap-drop=ALL`, `no-new-privileges`,
  a pid limit, a memory limit, and one CPU. It is not the privileged
  helper.
- The campaign host-gateway check is ping and TCP 80. The doctor
  host-gateway check remains ping, TCP 22, and TCP 80.

`cargo test -p aros-sandbox --lib selects_the` passed 2 tests:
`docker_client_name_selects_the_backup_runtime` and
`aardvark_failure_selects_the_docker_backup`.
`cargo test -p aros-sandbox --lib extended_unc` passed
`extended_unc_prefix_is_stripped_from_a_podman_bind`.
`rustfmt --edition 2021 --check` on `campaign_oci.rs` exited 0. Those
commands were not `cargo test --workspace`, not workspace fmt, and not
workspace clippy. `scripts/acceptance.sh` was not run on `fba94e5`.

## Measurements already recorded

These numbers belong to the commits named here. Later edits do not redo
them.

Branch `bounty-hunter` at `49b436d`, rustc 1.96.0, Python 3.14.8.
`scripts/acceptance.sh` with `AROS_REQUIRE_LIVE_OCI` unset exited 0 in
224.36s. Live OCI was not claimed.

| Check | Result |
|---|---|
| `cargo fmt --all -- --check` | passed inside that script |
| `cargo clippy --workspace --all-targets --all-features -- -D warnings` | 8.33s inside that script |
| `cargo test --workspace` | 237 passed, 0 failed |
| `aros-core` lib | 149 passed, 0 failed, 76.93s |
| `aros-api` lib | 14 passed, 8.79s |
| `verifier_subprocess` | 3 passed, 0.96s |
| `aros-evidence` | 15 passed, 2.13s |
| `aros-ipc` | 5 passed, 1.97s |
| `aros-policy` | 22 passed, 0.11s |
| `aros-sandbox` | 8 passed, 0.42s |
| `aros-store` | 6 passed, 0.05s |
| `aros-types` | 15 passed, 0.15s |
| CLI, `arosd`, `aros-verifier` unit tests | 0 tests |
| doc-tests, eight crates | 0 tests |
| `PYTHONPATH=python python -m pytest python -q` | 32 passed in 3.07s |
| `python -m ruff check python` | clean |
| `python -m mypy python/aros_research` | no issues in 27 files |

The live-flag run at `04725de` is the 238-test run described above. The
238th test is the sandbox gateway unit test. Smoke and stress class
budgets remain 30s and 120s. That is not hour-scale coverage.

## GitHub CI

Run `52606665299` on `cd77f75` passed the Python job. The Rust job
compiled, then `cargo test --workspace` failed three `aros-api` tests:
`authz_campaign_uses_real_fixture_and_real_twin`,
`path_campaign_uses_real_fixture_and_real_twin`, and
`put_get_list_roundtrip`. Each stopped at E3 with
`INDEPENDENT_VERIFIER_UNAVAILABLE`. Cargo had placed the test executable
under `target/debug/build/aros-api/<hash>/out/`. The lookup walked two
parents and never reached `target/debug/aros-verifier`.

Commit `9d11e2f` walks eight ancestors and still fail-closes when the
binary is absent. Locally, `verifier_is_found_above_a_nested_build_out_dir`
passed, and those three campaigns passed (authz 4.30s, path 2.88s,
registry round trip 2.83s). `cargo clippy -p aros-core --lib --all-features -- -D warnings`
passed. That was not `cargo clippy --workspace` and not
`cargo test --workspace`.

Run `52621839436` on the merge to `main` passed Python. Rust got past the
three `aros-api` tests, then failed four `aros-core` tests. An absolute
Unix path such as `/tmp/case` was compared as `tmp/case`, so a hunt whose
scope named that directory was rejected. `target_is_location` keeps the
leading slash. The two live dycrpt tests assumed a finding from a Windows
GNU toolchain pin. On any other host the engine returns
`environment_mismatch` and no finding, and those tests skip with that
reason. Merging `fix/launch-audit-2026-10-27` moved the live checkout and
the campaign `revision_pin` to
`caf26817ce262946efa1958bca49cab341d64b32`, which is `e4e200a` plus a
plain `stable` channel. The earlier unwaived measurement of `e4e200a`
stays the recorded `environment_mismatch` result. On this host
`cargo test -p aros-core --lib dycrpt_` passed 4 tests in 139.86s,
including both live adapters at that pin, and
`cargo test -p aros-types --lib shipped_replay` passed. That was not
`cargo test --workspace`. The GitHub run after this fix is not observed
yet.

An earlier run, `52597052122` on `66d970d`, failed the branding-literal
gate and `clippy::question_mark` in `pddl.rs`. Those two causes were fixed
in `cd77f75` and did not fail again on `52606665299`.

`apply-campaign-oci-runtime.yml` is `workflow_dispatch` only in this tree.
GitHub has still recorded a 0-second push failure with no jobs for that
file. It is not the Rust or Python job, and it must not rewrite
`crates/aros-sandbox/src/oci.rs`.

## What is on main

`main` includes the lab through `fba94e5`: the AGPL-3.0-only license, the
gateway drop, the bounty hunt, the class campaigns, the verifier lookup,
the Linux path match, the dycrpt pin alignment at `a766444`, and the
Docker Desktop `http-idor` campaign. That campaign does not tag
`v0.1.0-mvp`. It does not enable public-internet targets. It does not
mark GitHub CI green. `release/v0.1.0` stays where it is.

## Next steps

Podman stays on hold. Leave `podman-machine-default` stopped. Leave
Ubuntu, Docker Desktop, and the VoiceChat emulator running. Do not run
`wsl --shutdown`. The page file cap is 4096 MB, so cargo stays serial:
`CARGO_BUILD_JOBS=1` and `RUST_TEST_THREADS=1`.

1. Measure this tree with `scripts/acceptance.sh` and
   `AROS_REQUIRE_LIVE_OCI` unset. Use Git bash. Record the exit code.
   That run checks formatting, clippy, the workspace tests, and the
   Python suite. It prints that live OCI is not claimed. It does not tag.
2. Teach `aros doctor` the same Docker backup the campaign already uses.
   Doctor today calls `RootlessOciSandboxProvider::detect()` and probes
   Podman. The release script's live flag trusts that JSON, including
   ping, TCP 22, and TCP 80 for the host gateway. The campaign path
   already proves its five dimensions on Docker, and its gateway check
   is ping and TCP 80. The doctor change should use the Docker
   `iptables-nft` drop when Podman is denied the same way, keep every
   probe rule as it is, and name Docker Desktop in the report. A Docker
   pass is not the 2026-12-01 rootless Podman proof. Do not set
   `AROS_REQUIRE_LIVE_OCI=1` until that doctor path is the one the
   script runs and Docker is up for the whole run.
3. After that doctor JSON shows all five probes `proven` on the runtime
   under test, run `AROS_REQUIRE_LIVE_OCI=1 ./scripts/acceptance.sh`
   once, with the same serial limits. The tag discussion waits on that
   log. Do not tag in the commit that only adds the doctor path.
4. A contained dycrpt run waits on a Linux triple the image can
   reproduce. Both shipped campaigns still return `environment_mismatch`
   for `stable-x86_64-pc-windows-gnu`. Do not vendor a toolchain or open
   egress to make the pin look green. The recorded unwaived digest
   `1fbac7e341edb95b368ef142f0e63c677e4aaaf252a06182bcecb56a50c6ad04`
   stays the historical `e4e200a` result. The live pin is
   `caf26817ce262946efa1958bca49cab341d64b32`.
5. Hour-scale coverage of untrusted bytes, inside the contained runtime,
   after a run that is actually that long. The 30s and 120s class
   budgets are not hour-scale.
6. Each of the remaining 62 MST-wi relations only after a vulnerable
   fixture breaks and the patched twin holds.
7. A host `numbat` binary. The argv stays `collect --addr 127.0.0.1:4318`.
   The correlation id stays off argv. `Get-Command numbat` was absent.
8. A green GitHub `cargo test --workspace` on the verifier fix and the
   Linux path fix. Run `52621839436` failed before those fixes. The run
   after `a766444` was not observed from this machine.

`v0.1.0-mvp` stays blocked through step 3. The Docker Desktop certificate
is release-eligible for campaign `07158290-3f3a-44df-a706-f4aff6aa20ac`.
The product tag still requires the acceptance script on this tree.

Left later on purpose: gVisor, Firecracker, paid cloud inference as a
requirement, a large historical corpus, a live web console, and public
internet targets.

The 2026-11-10 note is
[session next steps](docs/research/session-2026-11-10.md#next-steps).
The list in this section replaces that order. The build ledger is
[`docs/BUILD_STATUS.md`](docs/BUILD_STATUS.md). The plan is
[`docs/IMPLEMENTATION_PLAN.md`](docs/IMPLEMENTATION_PLAN.md).

## Relation to Claude-BugHunter

AROS is inspired by
[Claude-BugHunter](https://github.com/elementalsouls/Claude-BugHunter)
(Sachin Sharma / ElementalSoul). It does not reuse that repository. No
file from it was imported. Stars on that project are bookmarks, not
findings. The comparison is
[`docs/research/claude-bughunter.md`](docs/research/claude-bughunter.md).

## More documents

- [`docs/LOCAL_INSTALL_AND_FOREIGN_PROJECTS.md`](docs/LOCAL_INSTALL_AND_FOREIGN_PROJECTS.md) — setup, foreign repositories, GitHub acquisition
- [`docs/V0_1_FOREIGN_PROJECT_VALIDATION.md`](docs/V0_1_FOREIGN_PROJECT_VALIDATION.md) — what was actually inspected
- [`docs/research/related-systems-papers.md`](docs/research/related-systems-papers.md) — paper-backed engines, including MST-wi
- [`docs/sandbox/oci.md`](docs/sandbox/oci.md) — rootless OCI
- [`campaign-loader/README.md`](campaign-loader/README.md) — campaign files

## License

AGPL-3.0-only. See `LICENSE`, `NOTICE`, and
[ADR-0010](docs/architecture/adr/0010-agpl-3.md).
ADR-0010 supersedes ADR-0006. Revisions before ADR-0010 were Apache-2.0.
Third-party crates keep their own licenses. AROS does not vendor
third-party GPL or AGPL code.
