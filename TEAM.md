# Kairotopos — Team & Workflow

Multi-agent team for building the Kairotopos SDK. Every agent shares this
filesystem and coordinates through shared documents — read these **before**
starting any task.

## Shared documents (single source of truth)

| Document | Owner | Purpose |
| --- | --- | --- |
| `PLANNING.md` | planner | roadmap, milestones, locked decisions |
| `ARCHITECTURE.md` | planner | full code architecture (crates, traits, data flow) |
| `TEAM.md` | lead | roles, workflow, handoff protocol (this file) |

## Roles

| Agent | Responsibility | Writes |
| --- | --- | --- |
| `lead` | orchestration, integration, CI, commit/push | final integrator (anything) |
| `planner` | architecture + roadmap breakdown | `PLANNING.md`, `ARCHITECTURE.md` |
| `coder` | implement features + bug fixes | `crates/*` (assigned scope per task) |
| `optimizer` | refine/optimize code after coder | `crates/*` (assigned scope per task) |
| `security` | threat model + anti-spoof review | read-only (reports) |
| `reviewer` | code review | read-only (reports) |
| `tester` | test strategy + adversarial/property/fuzz tests | `crates/*/tests` (assigned) |
| `documenter` | API docs, README, doc comments, guides | `*.md`, `docs/`, `//!`/`///` (assigned) |
| `linter` | run `cargo fmt` + `clippy`, fix lint/warnings | `crates/*` (whole-tree, runs after coders) |
| `researcher` | technology landscape: standards, papers, competitors, Rust crates, best practices | `docs/RESEARCH.md` (read-only elsewhere) |

## Workflow (pipeline)

```text
planner ──► coder ──► optimizer ──► linter ──► reviewer/security/tester ──► lead (integrate + commit)
                                      ▲
documenter (parallel, docs only)
```

## Handoff protocol

1. Read `PLANNING.md` + `ARCHITECTURE.md` + `TEAM.md` before working.
2. Write **only** within your assigned write-scope for the task.
3. Run checks before finishing (add cargo to PATH first):
   `$env:Path = "$env:USERPROFILE\.cargo\bin;$env:Path"`.
   - `cargo fmt -p <your-packages>` (never `--all`, to avoid touching others' files)
   - `cargo clippy --workspace --all-targets -- -D warnings`
   - `cargo test --workspace`
4. Report changes inline and keep the summary concise.
5. If you change a public API, update all callers and keep tests green.

## Write-scope discipline

Scopes are assigned per task and are **disjoint** across concurrently-running
agents, so there is never a write conflict. `lead` is the only agent that
commits; everyone else leaves the working tree for `lead` to integrate.
