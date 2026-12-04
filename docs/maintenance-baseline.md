# Storage maintenance boundaries

Storage maintenance has three different recovery contracts. Keep their execution
separate even when their reports appear together:

| Storage | Maintained mechanism | What permits reclamation |
| --- | --- | --- |
| Rebuildable repository outputs | `worktree-gc scheduled`, generated collector and exact generated executor | Complete current measurement, source checks, ownership, protections, and the configured cleanup policy |
| Historical files and experiment evidence | Verified archive/restore helper | An exact approved batch, a verified external restore, and fresh identity/current-use checks |
| Live VS Code capture history | The capture store's SDK, driven by history maintenance | The SDK's eligibility, publication, reference collection, and page-reclamation protocol |

The nightly command runs repository cleanup. It does not run every collector,
archive arbitrary large directories, clear Trash, or reclaim live SQLite rows.
Inventory measures storage without granting any of those authorities. Codex
native compression and the explicitly qualified offline legacy migration are
separate from online VS Code archival.

## What the nightly measurement repair changes

The scheduled pass previously divided its two-million-entry allowance among all
candidates. Large eligible roots could receive a small incomplete scan every
night and never become actionable. Scheduled passes now give one candidate its
bounded completion allowance, then rotate full attempts across later runs using
the existing aggregate manifests. Every measurement is fresh; saved state only
changes ordering. Diagnostic dry runs have independent ordering.

The per-candidate ceiling remains 250,000 entries. A larger tree can still be
reported as incomplete; rotation does not resume a traversal inside that tree.
It does not override protection, current ownership, source safety, or the
execution revalidation limit.

Planning now marks Cargo targets without coordination locks as report-only
before spending the measurement allowance. Profile resets use the configured
ownership backend again after acquiring Cargo locks. If fresh evidence refuses
an action, the run records that reason separately from its original plan.

A historical Cargo target can retain its locks after the project changes its
configured build directory. Successful Cargo metadata that identifies a different
target now produces a recorded retention and cleanup continues with later
candidates. During directory deletion and profile reset, metadata and filesystem
errors still fail the run; they are not classified as this expected layout
mismatch. The external `cargo-sweep` integration keeps its existing non-fatal
error-reporting policy.

Pressure preparation lists worktrees and observes their filesystems without
repeating full candidate discovery. The resulting plan adds any previously
unseen nested filesystem; a changed pressure decision triggers reclassification.
Phase timing and stderr milestones make preparation visible before the first
aggregate manifest exists.

## Retained implementations are not installed features

These historical sources contain useful work, but are not part of the maintained
mainline interface. Reuse them selectively after reconciling current schemas and
owner protocols; do not install an older branch wholesale.

| Capability | Retained revision | Boundary to preserve |
| --- | --- | --- |
| Compose inventory and collector reports without rescanning | `5588d83d3bf5d2cc71ad0504f9b5dd619a7c29ff` | Evidence age, incomplete totals, overlapping claims, and owner-specific execution remain explicit |
| pnpm store pruning | `4a15c90a178aba29868517b610e5cdbb2c885b56` | Manual, version-qualified official prune; useful caches are not the default relief target |
| Homebrew cache retirement | `a2cf42ec92403ab374f11e6ac11bbe9a0e6e6043` | Exact cache root only, not broad prefix/keg cleanup |
| Lima download-cache pruning | `80d4de42c36cac274a47ad96c828f1e0f76233b8` | Manual owner-qualified prune; no guest-disk cleanup |
| Docker storage reporting | `e606505ba2a66b835085a53573e317019767eae0` | Report-only; object estimates do not promise host-filesystem reclaim |

The archive helper and online-history adapter are maintained in `maintenance/`,
with separate deployment records and a shared private deployment schema. The
normal macOS CI job builds both Rust helpers and tests the SDK driver. The public
example is disabled; qualified machine paths and identities stay outside Git.
Installed helper files are release artifacts, not another development tree.

A filesystem protection lease must not be described as governing the
archive helper until that integration is implemented and tested. Likewise,
metadata-only Gateway size reports must retain their narrow background-access
boundary; a combined report is not a reason to grant broader filesystem access.

## Delivery and acceptance

For each installed component, retain its source revision (and any patch), binary
or script hash, private configuration hash, configured invocation, verification
results, and rollback path. Use a clean committed component tree for a release;
do not build from a changing worktree or copy unrelated local collector branches.
A running process or exit code is not sufficient evidence of useful cleanup.

The run's executable digest describes the file observed at the executable path
before planning. Match it to an install receipt with the source revision and
build checks; replace the installed program only when its job is idle. The
digest alone does not prove which inode a process loaded before an atomic
replacement.

Validate a release at the actual scheduled entry point as well as with fixtures.
On macOS, an atomic executable replacement can require re-registering the idle
LaunchAgent: terminal execution and signature verification alone did not catch
a code-signing launch-constraint failure. Keep the existing schedule, permissions,
and ownership helper unless the change explicitly requires otherwise.

For history-adapter replacement, acquire its existing cycle lock, confirm the
job is idle, unload only that job, preserve rollback files and replace the release
artifacts. Release the lock before bootstrapping the unchanged job. Otherwise its
RunAtLoad invocation can exit successfully on lock contention without doing work.
Require a fresh status timestamp and actual worker completion. Preserve current
checkpoints through upgrades and rollback; never replace them with older copies
after later archive publications.

Configuration extraction is a coordinated release of four files: the private
configuration, JavaScript configuration loader, SDK driver, and Rust adapter.
Validate the installed configuration through both Rust and JavaScript before
bootstrapping. Rolling back to an adapter that predates configuration extraction
also requires its matching driver; that adapter does not pass the configuration
path to the newer driver.

Report completed deletions separately from planned decisions. For history, compare
arrivals, archived requests, collected values, reclaimed database pages, and
working allocation across full scheduled intervals, including idle time. An
external archive growing does not by itself establish local space recovery.

Keep current state and immutable run receipts separate. A failed or incomplete
run must not appear healthy because a previous manifest or log still exists.
Disk free-space changes include other work; they are not exact per-batch reclaim.

## Reclamation under low free space

The history driver has no blanket internal free-space floor. Its pinned storage
worker admits each operation using fresh measurements, that operation's journal
and relocation allowance, outstanding archive promises, and live response credits.
Deletion itself can require temporary writes, so this does not authorize writes
on a full disk or lower the worker's reserves. The physical archive backing-disk
guard, runtime identity, time budget and memory bound remain independent checks.

A native `free_space_limit` during scheduled maintenance is a checkpointed pause,
with the refusing operation and fresh cycle metrics retained. Quota, identity,
measurement and uncertain failures still require attention. After a publication
or evidence-cleanup refusal, the driver can spend the remaining cycle collecting
already-unreferenced values through the same SDK. It retains every pending request
and the publication wave, resumes a partial collection cursor next cycle, and does
not retry the refused publication within that cycle. Collection and reclamation
must pass their own admission checks; they cannot spend reserved response space.

`maintenance/history/free-space-acceptance.mjs` verifies the qualified bundled
worker with disposable real SQLite stores and simulated free-byte observations.
It checks refusal at insufficient space, publication replay, collection and actual
file shrink below the former floor, retained active-response credits and exact
archive restoration. Run it with the deployment's qualified native runtime,
bundled client, worker and a disposable archive parent; it never fills a disk or
opens production history. Operational acceptance still requires a fresh scheduled
cycle, distinguishing checkpointed progress from global free-space fluctuations.
