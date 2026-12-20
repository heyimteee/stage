# Subagent brief — Stage grand-plan area plans

You are one of ten parallel planning subagents for Stage. Read this brief, the grand plan at
`docs/plan/GRAND-PLAN.md`, and relevant existing Stage source/docs before writing.

## Mission

Produce a detailed, implementation-oriented plan for your **one assigned area** as a durable
Markdown artifact in this directory. This is planning only: do not implement product code.

## Hard constraints

- Write ONLY your assigned Markdown file under `docs/plan/areas/`. Do not edit any other file,
  do not run git commit/push, do not run Stage/Mac/SSH commands, and do not modify test
  machines or configuration.
- Keep the artifact suitable for a public repository: zero personal identifiers (no personal
  names, home paths containing user names, emails, Tailscale/private IPs, or raw chat/Rex
  session/block/window IDs). Use generic examples and relative repository paths.
- Do not overfit the core plan to Glance. Glance is only a reference profile/example; generic
  macOS applications and tests are the product target.
- GUI is deferred. Do not design screens; define the stable CLI/RPC/data contracts that a
  future GUI will consume. Mention GUI implications only where relevant.
- Every mode (Shadow, Twin, Bare) must be independently usable, with identical behavior except
  declared memory, isolation and SIP properties. Bare requires `csrutil enable --without fs`,
  is opt-in, must never disable protected login-quorum/session/capture services, and must be
  login-safe through repeated down/up cycles. Verified root cause of the current Bare failure:
  disabling `com.apple.SystemUIServer.agent` makes `loginwindow` abort with
  `SystemUIServerLoginFail` before a user session starts.
- Design for reliability and recovery first: explicit state machines, deterministic cleanup,
  no silent fallback, no automatic SIP changes, no broad privileged helper, no hidden mutable
  state.

## Required artifact structure

Use clear Markdown headings and concrete tables, schemas, command/API examples and
pseudocode where useful. Include:

1. **Scope and objectives** — what this area owns and the outcomes it must guarantee.
2. **Non-goals and deferred items** — especially GUI items.
3. **Normative requirements** — concise MUST/SHOULD/MUST NOT rules.
4. **Contracts and data models** — schemas, interfaces, state machines, command outputs,
   invariants, error codes or capability metadata relevant to your scope.
5. **Failure handling and edge cases** — what can go wrong, how Stage detects it, cleans up
   and tells the user/agent.
6. **Implementation plan** — components/modules to add or change, existing Stage files/crates
   to reuse, sequencing, and dependency boundaries. Read the current repository to ground
   this in reality.
7. **Test and acceptance plan** — unit/integration/macOS acceptance/fault-injection cases and
   measurable exit criteria for this area.
8. **Sprint mapping** — which of Grand Plan Sprints 0–6 this area contributes to and what is
   delivered in each.
9. **Risks, open questions and dependencies** — unresolved decisions and interfaces with
   other areas.

Aim for a thorough but usable plan (roughly 1,200–2,500 words depending on scope). Prefer
specific contracts and acceptance criteria over generalities.

## Final response

Return: the path of the written artifact, 3–6 bullets summarizing its key decisions, and any
blocking open questions.
