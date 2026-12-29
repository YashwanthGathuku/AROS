# Research notes

External systems, papers, and designs that AROS can use without becoming
a chatbot or a scanner.

| Note | What it is |
|---|---|
| [related-systems-papers.md](related-systems-papers.md) | Survey of similar products, proven papers, and **how to run AROS agents without an LLM**. |
| [llm-free-slices.md](llm-free-slices.md) | Ordered ledger of LLM-free implementation slices (what shipped, how verified, what it is not). |
| [testing-other-projects.md](testing-other-projects.md) | How to point AROS at another checkout, a twin, or a pinned dependency — and which trees can actually be tested. |
| [crush-testing.md](crush-testing.md) | 2026-10-20 research: what a deep stress-test product can honestly claim, the five oracles, and the build order. The first slice, `crash-crusher`, is recorded at the end of that note. |
| [bug-bounty-hunter.md](bug-bounty-hunter.md) | 2026-11-03 research: how HackerOne, Bugcrowd, disclose.io, Haddix, and Li define scope and a report. The code on `bounty-hunter` is a local program file, an unsent draft, a hunt that stays on one in-scope asset, notes from one accepted oracle line, and a local board of the hunt journal. |
| [session-2026-09-22.md](session-2026-09-22.md) | What landed on 2026-09-15, 2026-09-22, and 2026-09-29 (`0fb3353`, one oracle line), where it is written down, and the next steps in order. |
| [session-2026-11-10.md](session-2026-11-10.md) | Acceptance script, the live-flag failure on `host_gateway_probe`, the later live-flag pass after the gateway drop, both unwaived dycrpt stops, the [next plan](session-2026-11-10.md#next-plan), the [next steps](session-2026-11-10.md#next-steps), and the [UI pages that exist](session-2026-11-10.md#ui) (`49b436d`, `6b90aca`, `0fcfad2`, `67ea8ac`, `f800ee1`, `04725de`). |
| [claude-bughunter.md](claude-bughunter.md) | How an AROS campaign runs compared with Claude-BugHunter (Sachin Sharma). Inspired by that project. No skill, command, or engine file is reused. |

These notes do not weaken AROS invariants: no authority in the LLM, no
vulnerability without falsifiable evidence, fail closed without containment.
