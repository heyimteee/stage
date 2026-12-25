# Delivery workflow

How a ticket goes from plan to merge. Written after the #4/#5/#11 retrospective: review and the
gate caught real defects, but most extra iterations were preventable — design flaws found only
in final review, open-ended problems with no written target, macOS/clean-environment failures
found last, and self-reports that the gate then contradicted.

## Per ticket

1. **Design review first (security-critical or open-ended work).** Before implementation, a
   reviewer writes the invariants (from the threat model in `docs/SPEC.md` and the area plan) and
   an adversarial test corpus. Implementation starts from failing corpus tests. Examples: root
   helper operations (#5), redaction (`areas/redaction-contract.md`).
2. **Small increments.** Split the ticket into slices that are reviewed as they land, not one
   end-of-ticket diff. A review covers one slice plus its integration points.
3. **Early CI.** Implementer branches are pushed (by the lead) at each slice, so Linux and macOS
   feedback arrives during implementation. Local runs are not a macOS substitute.
4. **One gate.** `dev/gate.sh` is the only verification tool — implementers (in place, on a
   committed tree), the lead (`--rev <sha> --stress`) and CI all run it. Reports quote its
   summary; counts are never derived or estimated.
5. **Review.** Independent review per slice (Opus for security-critical code); the lead reads the
   riskiest parts. Blocker bar: an exploitable defect, a leak, a regression, or a violated
   invariant. Narrower discoveries in open-ended domains become corpus entries and recorded
   follow-ups, not merge blockers, unless they leak.
6. **Merge.** Gate with stress passes, CI green on both OSes, real runs where the ticket touches
   the Mac; fast-forward into the integration branch; delete the worktree and branch.

## Rules that became checks

A correction made twice becomes a policy rule, a test, or a gate step — not a reminder. Current
examples: hermetic test HOME and macOS cross-check in the gate; `*_matrix_covers_*` naming so
stress skips exhaustive matrices; `defaulting-results` (unknown must not become ok/empty/zero);
no test-only trust seams in production code; build output kept in budget by
`dev/target-guard.py`.
