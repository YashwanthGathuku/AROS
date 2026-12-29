# AROS and Claude-BugHunter

AROS is inspired by [Claude-BugHunter](https://github.com/elementalsouls/Claude-BugHunter)
(Sachin Sharma / ElementalSoul). AROS does not reuse it. The two products
are different. Nothing from that tree is in this repository: no skill, no
`cbh` command, no `engine/` module, and no payload library.

The read was a depth-1 clone of v2.1.0 on 2026-12-01. That clone had 85
skill directories, 16 slash-command files, 62 files under `engine/`, and
411 files in total. `pyproject.toml` installs the `cbh` package only.
`engine/` is run as `python engine/engine.py`. Python and shell code are
MIT. Skill methodology, wordlists, regex catalogs, severity rubrics, and
docs are CC BY 4.0. Eight skills and the slash commands are vendored from
`shuvonsec/claude-bug-bounty`. The GitHub API that day reported 31348
stars and 3181 forks. Stars are bookmarks. They do not decide whether a
model call is a finding.

## How AROS runs

The trusted plane is Rust. The research plane is Python. A campaign is a
JSON file under `campaign-loader/`. The harness stays in
`campaign-loader/harnesses/` and is not written into the target.

1. The operator names an authorized local target. Public internet targets
   are outside AROS v0.1.
2. Rust loads the campaign and enforces policy before any dangerous
   operation. The policy is default-deny. The model has no tool authority.
3. A surface map can suggest classes. A suggestion is a hypothesis. The
   one accepted oracle line in a target is data. The rest of a target file
   is untrusted and is not instructions.
4. An unwaived run executes the generator through
   `CampaignOciTarget::exec_generator` on an internal network. The five
   packet probes for that network have to be `proven` on that run. If
   containment cannot be shown, the campaign fails closed.
5. Stdout is judged by the campaign oracle. The evidence ladder is E0–E7.
   The attacker context and the verifier context stay separate. A higher
   level needs an independent re-run, and a patched twin where the class
   requires one. The original target tree is not modified. Remediation is
   not accepted without a re-attack.
6. The local report is `evidence-report.html`. AROS does not submit it to
   a bounty program.

On 2026-12-01 the live-flag acceptance script exited 0 after commit
`04725de`. All five probes were proven. No campaign entered
`exec_generator` during that run. On 2026-12-29 unwaived `http-idor`
did enter it, on Docker Desktop, because Podman could not start
aardvark-dns. The certificate is in `docs/BUILD_STATUS.md`. That run
is not a rootless Podman proof, and `v0.1.0-mvp` stays untagged.

## How Claude-BugHunter runs

It has two drivers.

The skill driver is a set of `SKILL.md` files and slash commands for
Claude Code, OpenCode, Codex CLI, Hermes, and AntiGravity. The model is
the operator. The slash commands and `/hunt` stay Claude-Code-only.

The engine driver is decision support. `ALL_PHASES` are recon, rank, map,
hunt, validate, and report. `DEFAULT_PHASES` are recon, rank, and map,
and then it stops. `--hunt` opts into the rest by shelling out to
`claude -p` with `--permission-mode bypassPermissions`. Allowed tools
include Bash (`curl`, `python3`, `jq`, `openssl`, `base64`) and Burp MCP
when configured. Skills are off during that hunt by default. The model
default recorded in the clone was `claude-sonnet-4-6`, with 40 turns and
a 600-second timeout.

Scope is a host allowlist. Deny wins, and the default is deny. A rule
that names a scheme, port, or path is widened to the host. The rules of
engagement are injected into the agent prompt. `--allow-intrusive` lifts
the state-changing ban. The scope audit flags an out-of-scope host in the
agent's text after the run. It does not delete the candidate. A hunt
refuses an out-of-scope URL before the agent starts.

A confirmed finding is a JSON boolean from a second `claude -p` call.
`engine/verifier.py` can replay one idempotent GET for `lfi`, `sqli`,
open redirect, and XSS. That replay does not set severity and does not
change the confirmed set. `cbh triage` checks seven questions as phrases
in the finding markdown. A failure of question 2 or 5 downgrades the
write-up. Another failure kills it. The engine's closure is clean only
when every discovered URL, parameter, and class has a covered verdict.
A blocked item stays a gap in the report.

Their design leaves internal Active Directory, command-and-control,
persistence, lateral movement, evasion, and kernel or browser
exploitation out of scope. The README's hunt transcript is illustrative.
The Juice Shop ablation in `eval/BASELINE.md` (2026-08-25, three
challenges) was 3/3 with skills off and 3/3 with skills on. Their eval
note treats that as a weak skill comparison because Juice Shop is widely
memorized. It is not a result on a novel target.

## Where the shapes meet

These ideas match a design AROS already requires. They were taken as
shape, and the files were not imported.

- Map the surface before spending a model call.
- Scope is a deterministic allowlist, and a deny wins.
- The report says which discovered cases were never tested.
- A model suggestion stays a hypothesis until something else proves it.

## Where the products diverge

| Question | AROS v0.1 | Claude-BugHunter |
|---|---|---|
| Who may run a tool | Rust policy, before the tool starts | The hunt agent, inside `claude -p`, constrained by prompt text and a later scope audit |
| What a finding is | An oracle judgement plus the evidence ladder, with an independent verifier context | A model JSON boolean, optionally corroborated by one GET replay that does not promote |
| Where the target may be | An authorized local tree. Public internet is outside v0.1 | A scoped program, including public internet hosts |
| Where the experiment runs | A rootless OCI network whose five probes are proven on that run | On the operator machine, through the agent's shell |
| What happens if containment is missing | The campaign fails closed | The engine has no equivalent OCI gate |
| How a write-up is checked | Re-run the campaign. The seven-question phrase scan is not a gate | `cbh triage` scans the markdown for seven questions |
| What is submitted | Nothing. The report stays local | A report the operator can take to a program |

The parts AROS does not adopt are public-internet targets, agent-issued
`curl` as the experiment, `bypassPermissions`, model JSON as a finding,
and a keyword or second-model gate.
