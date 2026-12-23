# Stage — agent instructions

Stage is a general-purpose macOS GUI testing runtime (spec: GitHub issue #1; plans in `docs/plan/`;
contract and safety rules R1–R8 in `docs/SPEC.md`). The lab Mac runs the stage under the hidden
account `glance-stage`.

- Never act on the console user, their apps/files, `/Applications/Glance.app`, or Discord.
- Do Mac work only through guarded `stage exec`/`stage run` and the viewer; never start GUI apps over
  SSH.
- Log the stage in/out only via `stage up/down/reset`; keep it up.
- Run long Mac flows under `systemd-run --user --collect --unit=...`.
- Admin rights on `glance-stage` only with the user's explicit approval.
- Report checks that did not run as `not run`.
- `prototypes/` is reference, not runtime.
