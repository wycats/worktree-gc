# worktree-gc

`worktree-gc` inventories development storage and reclaims eligible generated
outputs while preserving source and active work. It also triages stale Git
worktrees. The [maintenance baseline](docs/maintenance-baseline.md) distinguishes
the nightly path, manual tools, application-owned archival, and retained
implementations that are not installed features.

It is conservative by default:

- the current worktree is never removed
- dirty worktrees are kept for a second pass
- detached worktrees are kept to preserve commit reachability
- tracked files inside generated directories prevent deletion
- cleanup writes a JSON manifest under the repository Git common dir before executing

## Usage

Install from source with Cargo:

```sh
cargo install --locked worktree-gc
```

`worktree-gc` requires Rust 1.89 or newer.

After a version has been published to crates.io and its matching `vX.Y.Z`
GitHub release has completed, `cargo-binstall` can install the prebuilt binary:

```sh
cargo binstall worktree-gc
```

Run from a local checkout:

```sh
cargo run -- triage --repo /path/to/repo
cargo run -- cleanup --repo /path/to/repo
cargo run -- cleanup --repo /path/to/repo --execute
```

Use repeatable `--root` options to discover and clean every repository under
one or more directory trees:

```sh
cargo run -- cleanup \\
  --root /path/to/code \\
  --root /path/to/another/repository
```

Discovery stops descending when it reaches a Git repository, skips generated
directories and materialized backups, and deduplicates linked worktrees by
their Git common directory. Each owning repository contributes all of its
linked worktrees, including worktrees located outside the discovery roots.
`--root` and the single-repository `--repo` mode are mutually exclusive.
Multi-root cleanup writes the ordinary per-repository manifests plus an
aggregate manifest under `$XDG_STATE_HOME/worktree-gc` or
`~/.local/state/worktree-gc`.

`triage` reports prunable metadata, dirty worktrees, stale clean worktree removal candidates, and generated directory cleanup candidates. `audit` is kept as an alias for `triage`.

By default, stale clean worktrees are removal candidates after 30 days, and generated directories are considered stale after 7 days:

```sh
cargo run -- triage --repo /path/to/repo --stale-days 45 --generated-days 14
```

Generated directory cleanup also considers recent worktree activity. When disk
is tight and you want rebuildable generated directories judged only by their own
activity, use `--generated-activity-only` with a shorter generated window:

```sh
cargo run -- cleanup --repo /path/to/repo --generated-days 3 --generated-activity-only --execute
```

Activity detection samples mtimes up to six levels deep inside each generated
directory, not just the directory itself. A build cache whose top-level mtime
is old but whose nested entries (`.next/cache/...`) are churning is treated as
active and kept.

Build caches are cheaper to rebuild than installs, so `.next`, `.turbo`, and
`target` default to a tighter 3-day window while other names use
`--generated-days`. Override any name's window explicitly with
`--generated-window NAME=DAYS`:

```sh
cargo run -- cleanup --repo /path/to/repo --generated-window .next=1 --generated-window node_modules=14
```

To also skip directories that a running process holds open (a live dev server
or package manager), add `--check-in-use`. On macOS, planning uses a bounded
native `libproc` PID snapshot of cwd/root vnode paths, file-backed memory
mappings, and vnode descriptors, then matches every path recursively against
all generated candidates in memory. Other Unix platforms, or a native
capability/API failure, use one machine-readable global `lsof` snapshot with
NUL-delimited byte paths, so non-UTF-8 names are not silently dropped. Native
time or resource-budget exhaustion instead fails closed without starting that
second global scan. Every execution pass takes fresh evidence and rechecks each
candidate before mutation. If neither backend is available or the snapshot is
indeterminate, an explicitly requested ownership check retains all candidates
rather than granting mtime-only deletion authority:

```sh
cargo run -- cleanup --repo /path/to/repo --generated-activity-only --check-in-use --execute
```

### Privileged ownership evidence on macOS

macOS can deny process-path inspection even when the process is visible to the
current user. Release archives for macOS therefore also contain
`worktree-gc-ownership-helper`, an evidence-only LaunchDaemon. The helper has no
cleanup command and cannot delete a generated tree. It accepts bounded
ownership requests from one configured local UID, verifies every requested path
against a root-owned canonical allowlist, and returns only matching cwd, root,
mapped-file, and open-file observations. The root-owned service captures one
machine-readable global snapshot with `/usr/sbin/lsof`, rejects nonzero status
or warning output, and filters the complete snapshot to the requested roots.
This supplies evidence for processes that ordinary-user inspection cannot see
without granting the cleanup controller root authority.

Install the helper explicitly from an extracted release archive:

```sh
sudo ./worktree-gc-ownership-helper install \
  --client-uid "$(id -u)" \
  --client-gid "$(id -g)" \
  --root /Users/me/Code \
  --root /Users/me/plugins
```

The installer atomically places the helper under
`/Library/PrivilegedHelperTools`, writes its owner-only configuration under
`/Library/Application Support/worktree-gc`, and bootstraps
`com.wycats.worktree-gc.ownership-helper`. The Unix socket authenticates the
peer UID and is available at
`/Library/Application Support/worktree-gc/run/ownership.sock`. On startup the
helper can recreate that one root-controlled `run` directory when the durable
application-support parent is intact; it never recursively recreates missing
ancestors or accepts aliases, writable directories, or unexpected filesystem
objects. A bounded, sanitized last-startup error remains under the durable
application-support directory until the helper has established the expected
root-owned socket identity and permissions. Inspect the service and that
diagnostic evidence without mutation:

```sh
./worktree-gc-ownership-helper status
./worktree-gc-ownership-helper probe --root /Users/me/Code/repo/target
```

Removal is likewise explicit and limited to the helper-owned service files:

```sh
sudo ./worktree-gc-ownership-helper uninstall
```

Installing the helper does not change cleanup behavior until scheduled
configuration selects it. The ordinary process retains all protection, source,
lock, quarantine, and deletion authority.

Active Rust `target` directories receive a built-in incremental-cache sweep
during ordinary cleanup planning. They also receive an atomic profile-reset
pass. Rustc incremental roots with no session activity for 14 days are
selected for in-place pruning; host and cross-target Cargo profiles such as
`debug` and `release` that have been inactive for 7 days are reset as a unit
while holding every Cargo profile lock. A whole `target` directory that has
been inactive for 3 days remains a wholesale deletion candidate. The dry run
records every incremental root and Cargo profile, including its path, Cargo
target when present, newest activity, age, and planned action.

Override the built-in incremental window with an explicit strategy:

```sh
cargo run -- cleanup --repo /path/to/repo --sweep target=rustc-incremental:7 --execute
```

Override the Cargo profile window independently:

```sh
cargo run -- cleanup --repo /path/to/repo --sweep target=cargo-profile-reset:14 --execute
```

Restrict an explicit sweep to one exact generated tree when a repository family
contains linked worktrees or nested Cargo projects:

```sh
cargo run -- cleanup --repo /path/to/repo --no-default-generated \
  --sweep target=rustc-incremental:14 \
  --sweep target=cargo-profile-reset:1 \
  --sweep-path /path/to/repo/target
```

`--sweep-path` only narrows in-place sweep planning. It never makes a generated
tree eligible for wholesale deletion, and unmatched generated trees are not
traversed looking for a nested match.

Profile reset deliberately works at Cargo's profile boundary instead
of interpreting private fingerprint JSON or reconstructing artifact hashes.
This reclaims the profile's `deps`, `.fingerprint`, `build`, and incremental
outputs together while preserving other profiles. Cross-target profiles are
reset at the same Cargo-owned boundary when their layout is
`target/<target-spec-name>/<debug|release>` and the profile contains Cargo's
`.cargo-lock`. Custom profile names and deeper or otherwise unclassified
layouts remain report-only.

Before pruning, `worktree-gc` verifies the directory against `cargo metadata`
and leaves shared or external build directories untouched. Planning and
execution require complete ownership evidence and retain profiles with an open
file, mapped executable, or other live process path. Execution waits for Cargo's
profile lock, rechecks activity and ownership, atomically moves the stale
profile into a tool-owned quarantine, releases the lock, and then deletes the
quarantine. A later execution recovers quarantine left by an interrupted run.
This candidate-scoped ownership requirement always applies to profile reset;
`--check-in-use` controls the broader generated-directory and worktree checks.

The legacy `cargo-sweep` backend remains available as an additional explicit
strategy for fingerprint-associated outputs. It can prune by age or keep an
active target within a size budget:

```sh
cargo run -- cleanup --repo /path/to/repo --sweep target=cargo-sweep:3 --execute
cargo run -- cleanup --repo /path/to/repo --sweep target=cargo-sweep:max-size=50GB --execute
```

When multiple strategies are configured, the built-in incremental sweep runs
first, followed by Cargo profile reset and then the legacy backend.
`cargo-sweep` intentionally leaves rustc's `incremental/` cache
directories alone and requires `cargo-sweep` on `PATH`
(`cargo install cargo-sweep`). Before invoking it, `worktree-gc` verifies the
Cargo build directory and waits until it holds every existing host and
cross-target profile lock. If the external command cannot run, an error is
reported for the directory and cleanup continues.

Use `--no-default-sweeps` to retain the generated-directory defaults without
the built-in incremental sweep. `--no-default-generated` starts from an empty
generated-directory policy and also disables default sweeps. Explicit
`--sweep` entries remain available with either flag.

Generated directory defaults are:

- delete candidates: `node_modules`, `.next`, `.turbo`, `target`
- report-only candidates: `dist`
- in-place sweeps: `target=rustc-incremental:14`
- Atomic Cargo profile reset: `target=cargo-profile-reset:7`

You can add repo-specific generated directory names:

```sh
cargo run -- triage --repo /path/to/repo --delete-generated coverage,.cache --report-generated build
```

Or start from an empty generated-directory policy:

```sh
cargo run -- triage --repo /path/to/repo --no-default-generated --delete-generated coverage
```

## Storage inventory

Use `inventory` to find the directories that account for a root's disk usage
before deciding which domain-specific cleanup policy should own them:

```sh
worktree-gc inventory ~/Code ~/.codex --depth 2 --top 20
worktree-gc inventory ~/Library/Application\ Support --depth 1 --json > inventory.json
worktree-gc inventory ~/Library/Application\ Support/local-sandbox/vfkit/base.img --json
```

Directory roots are visited once and retain only the requested shallow
aggregates, so `--depth` controls report detail rather than making totals
partial. Exact file roots are measured directly without enumerating their
parent directory, which makes indexed large-file results cheap to verify.
`--top` keeps the largest children beneath each displayed directory.
`--max-entries` (default 2,000,000 across all requested roots) is a hard work
bound; a report says `incomplete` if it reaches that limit. Traversal stays on
each root's filesystem unless `--cross-filesystems` is explicit, never follows
symlinks, and deduplicates hard-linked files. Fair resumption keeps wide trees
from monopolizing the budget, while a fixed live-reader cap prevents resumable
directory cursors from exhausting process file descriptors.

On macOS, directory enumeration and file accounting use `getattrlistbulk`;
exact file roots use `getattrlist`.
Alongside logical and allocated size, APFS reports
`ATTR_CMNEXT_PRIVATESIZE` as `private_reclaimable_bytes`: a conservative floor
for space immediately private to the visited files. APFS clones can share
extents, so deleting an entire clone family can reclaim more than this floor;
ordinary path allocation can substantially overstate the space freed by
deleting only one clone or one pnpm-linked dependency tree. Other platforms
report logical and allocated bytes and mark private-byte accounting incomplete.

Inventory is read-only and deliberately separate from scheduled cleanup in
this first version. Its structured output is the evidence surface for adding
domain collectors and, later, cached physical-reclaim estimates to pressure
ordering without turning scheduled runs into broad recursive scans.
For multi-root scans, the global entry budget is divided fairly across the
remaining roots and unused shares flow forward, so one large tree cannot hide
every later storage domain. Within a root, queued sibling directories share the
remaining root budget for the same reason: a wide early subtree is reported as
incomplete instead of hiding every later sibling.
The durable collector contract and incremental delivery order are documented
in [`STORAGE.md`](STORAGE.md).

### Gateway owner reports

`gateway-storage-report` correlates a saved inventory with one or more
extension-issued `GatewayStorageInventoryV1` reports. It is a standalone,
report-only adapter: it cannot clean storage, emit an execution command, or
turn filesystem observations into owner activity, protection, export, or
eligibility claims.

```sh
worktree-gc gateway-storage-report \
  --inventory-manifest inventory.json \
  --gateway-manifest gateway-code.json \
  --gateway-manifest-dir "$CODE_GLOBAL_STORAGE/storage-inventory-v1" \
  --json > gateway-storage-report.json
```

Explicit manifests and repeatable manifest directories may be combined.
Directory discovery is non-recursive, accepts only regular `.json` files,
sorts and deduplicates canonical paths, and has fixed file-count and byte
budgets. Owner `file:///` URIs are validated and canonically contained before
correlation. If the saved inventory did not retain an exact unit path, the
adapter runs one exact-path, one-filesystem inventory subpass under a shared
global and per-unit entry budget; it never substitutes an ancestor's total.

Stable and Insiders observations remain independent and non-additive. A shared
`rootId` at the same canonical root is reported as such. If the same `rootId`
names different owner root URIs, filesystem correlation is suppressed instead
of guessing which owner identity is authoritative. Different root IDs that
resolve to the same physical root receive a separate non-additive overlap
group. Each unit explicitly selects `inventory-manifest-exact`,
`exact-unit-subpass`, or `unavailable` as its filesystem evidence source.
For closed owner snapshots, the correlated unit also exposes
`derived_closed_age_ms` with basis `owner-snapshot-plus-manifest-elapsed`. This
adds elapsed time since the immutable owner report to its original
`closedAgeMs`; the source value remains unchanged under `owner_report`, and the
derived value does not upgrade liveness or cleanup eligibility.
JSON output intentionally retains the owner-issued local URIs for local
reconciliation and is not a support-safe export artifact.

### Generated opportunity coverage

`collect generated` is the report-only repository drill-down used after broad
inventory identifies a large development root:

```sh
worktree-gc collect generated \
  ~/Code ~/plugins ~/.codex/worktrees ~/Documents/Codex ~/Documents/sandboxd \
  --max-discovery-entries 1000000 \
  --max-entries 2000000 \
  --max-entries-per-artifact 2000000 \
  --top 30
```

Repository discovery is hidden-file aware, recognizes linked-worktree `.git`
files, stops at repository and generated-tree boundaries, and shares a bounded
entry budget across the requested roots. Classification takes one complete
ownership snapshot and reuses cleanup's Git, activity, tracked-content, and
recursive-protection rules. APFS measurement then gives each generated root a
fair slice of the global measurement budget instead of letting an early large
tree hide later opportunities.

The manifest reports discovery and measurement completeness per requested
root, repositories and linked worktrees found, safe/active/protected/tracked/
incomplete/report-only counts, and cumulative private reclaim by generated
kind and rebuild-cost class. Overlapping requested roots retain independent,
explicitly non-additive coverage totals. This command has no execution
surface: deletion still requires a fresh cleanup manifest and the exact
manifest/digest-bound executor.

The human report is an opportunity ranking rather than a `du` ranking. It
lists complete APFS-private measurements first, separates complete retained or
blocked roots from rebuildable roots, and moves incomplete lower bounds into a
separate queue. This matters for APFS clones and pnpm-linked trees, where path
allocation can substantially exceed the space deleting one path would reclaim.

Large generated roots can be completed over several bounded collector runs:

```sh
worktree-gc collect generated ~/.codex/worktrees \
  --resume-manifest ~/.local/state/worktree-gc/collectors/PRIOR-generated-dry-run.json \
  --max-entries 4000000 \
  --max-entries-per-artifact 2000000
```

A version-compatible resume manifest carries identity-matching incomplete
observations forward as completion-priority hints. Complete observations are
measured again because a bounded activity sample cannot prove that every deep
descendant is unchanged. Every artifact records its measurement source,
traversal evidence, and observation time; scan failures remain distinct from
clean entry-budget lower bounds. These resumed observations remain report-only
prioritization evidence; cleanup always creates a fresh manifest and repeats
exact identity, measurement, ownership, protection, tracked-content, and lock
checks.

Use `--json` for the complete structured opportunity run. `--top` affects only
the bounded human sections; the durable collector manifest retains every
discovered artifact.

### Completed artifact families

The normal `scheduled` report can read an existing Maintainer trial retention
record directly. Enroll the record once in private configuration:

```toml
[reports]
maintainer_retention = ["/private/trials/current/RETENTION.json"]
```

Each run (including `scheduled --dry-run`) reads `currentFullGuestSets` afresh,
so adding or retiring a trial in the owner's record does not require editing
another index. The report carries the record's digest, owner, recorded state,
per-trial retention reasons and review dates, next closeout, and retained
cache/baseline references. It appears in both the normal console report and
the aggregate manifest's `retention_review` field.

This first adapter supports the Maintainer `currentFullGuestSets` shape: `owner`,
`state`, `cache`, `preservedBaseline`, `previousGuestReleaseAuthorizedByThisRecord`,
`reviewAt`, and `nextCloseout`, with guest entries containing `path`, `reason`,
and `reviewAt`. `additionalPreservedGuestSet` and `compactExports` are optional.
It does not guess membership from other JSON shapes or directory names. Missing,
malformed, changed, or unsupported records are visible report issues and do not
abort unrelated cleanup.

All guest sets imported by this adapter remain **retained**. A stopped trial,
passed check, old review date, compact export, or release flag does not establish
retirement authority. Referenced caches and baselines are shown separately;
they can retain shared blocks and are never scanned or counted again as family
members. The report is appended after cleanup and cannot add deletion candidates.

Measurements reuse the inventory scanner on the exact guest-set paths, bounded
to 20,000 entries total and 5,000 per path (at most 128 paths and 16 records).
After three seconds no more path scans start; a filesystem call already in
progress is not forcibly interrupted. Missing paths, symlinks, aliases,
overlaps, and incomplete scans cannot yield a summed reclaim floor. No archive
payload is read and no restore is repeated.

For retrospective investigation or a different owner's explicit evidence,
`collect families` still correlates a supplied family declaration with saved
inventory:

```sh
worktree-gc collect families \
  --inventory-manifest inventory.json \
  --family-manifest /private/cleanup/related-artifacts.json \
  --json > family-review.json
```

A supplied private declaration names the related paths and points to existing
records by SHA-256. It is not needed by the scheduled Maintainer adapter.
`--family-manifest` is repeatable. A minimal example is:

```json
{
  "family_version": 1,
  "families": [{
    "id": "finished-experiment",
    "owner": "experiment owner",
    "observed_at_unix": 1796400000,
    "membership_complete": true,
    "lineage": {"path": "/private/cleanup/original-experiment.json", "sha256": "<actual record digest>"},
    "members": [{
      "path": "/builds/experiment/benchmark-copy",
      "disposition": "regenerable",
      "release": {"path": "/private/cleanup/owner-release.json", "sha256": "<actual record digest>"}
    }]
  }]
}
```

List the whole related set, including retained baselines. Member dispositions
are `active`, `retained`, `unknown`, `regenerable`, or `archived`. `archived`
requires `release`, `verification`, and `recovery` references, each with the
same `path`/`sha256` structure. These reference the original proof's actual
contract; a partial restore is not upgraded to full verification. No archive
bytes are read. After retirement, add a family-level `retirement` reference to
the existing completion receipt so it leaves the opportunity queue without
discarding the historical measurements. Never rewrite old proof records to
satisfy a newer contract.

The human report separates recorded completed, retained/unresolved, and retired
families. Completed families with large nonprivate allocation receive a review
lane ahead of ordinary private-floor ordering. The signal is the **largest
single member's nonprivate allocation**, never the sum of clone sizes and never
a family reclaim estimate. A small private floor cannot hide a large completed
snapshot family; external clone references can still prevent shared-block
reclamation. Do not group unrelated paths merely by size, name or age: the
lineage reference must support the owner's declared relationship.

Only exact inventory nodes are correlated. Complete, disjoint members on
one filesystem get a summed private floor; missing, conflicting, incomplete or
cross-filesystem observations do not. Overlapping families are explicitly
non-additive. Missing or changed proof records leave the family unresolved.
Inputs and evidence reads are bounded, and their hashes and observation times
remain in the report. This is a snapshot of recorded facts, **not current
liveness, source identity, protection or deletion authority**. Refresh the
inventory/owner records when preparing an actual batch, retain its approved
recovery contract, and use the existing exact-batch retirement checks. Measure
volume free space afterward, distinguishing image capacity from physical SSD
space. No nightly deletion policy changes.

### Recoverable archived-child migration (opt-in, macOS)

`codex-migration` packages the verified external-backup → first-party migration
→ continuation-check sequence into a bounded batch. It is a separate policy
domain from generated-tree deletion and from `collect codex-sessions`.

```sh
worktree-gc codex-migration --config /absolute/path/migration.toml
# After enabling the policy and approving its activation:
worktree-gc codex-migration --config /absolute/path/migration.toml --apply
```

The first command reads index/file metadata and emits a JSON plan to stdout. It
does not read rollout contents, create a backup/journal, or invoke migration.
The second requires `enabled = true` and a quiet Codex store. Both are independent
of the existing `scheduled` command; this change installs no scheduler.

Apply emits content-free task/stage progress to stderr, with a one-second
heartbeat during supervised I/O and decompressed bytes/rate during continuation
reads. Each verified task is announced immediately. Stdout remains one JSON
report; a failed/interrupted batch includes completed results, `completed: false`
and `failed_thread_id`, while retaining a failing exit status. Startup failures
before planning can still produce only stderr. Durable per-task journals remain
the recovery authority if a process is forcibly killed before printing a report.

Keep progress visible in the external Terminal. For a separately approved run
with fresh output paths, Bash can retain it as well:

```bash
umask 077
set -o pipefail
worktree-gc codex-migration --config /absolute/policy.toml --apply \
  2> >(tee /absolute/fresh-progress.log >&2) > /absolute/fresh-result.json
```

Before reserving a shutdown window, benchmark a representative **retained
external original**, using its verified journal while Codex remains open:

```sh
worktree-gc benchmark-codex-migration --config /absolute/policy.toml \
  --journal /absolute/verified-journal.json
```

This read-only, ten-minute-bounded command verifies the backup identity, hash,
external volume and original continuation using the production parser and
streaming implementation. It reads no live rollout/index and invokes no native
Codex migration. Its JSON reports decompressed bytes, reader duration and
throughput. Use those measurements alongside observed backup/native/recovery
times to state an estimated shutdown duration; a configured timeout is an upper
bound, not an ETA. Small synthetic rehearsals qualify correctness separately
from representative throughput. Following partial success, prepare an exact
remaining-candidate packet rather than rerunning a policy that could select new
tasks to replace the already migrated ones.

Use `codex-migration --config /absolute/policy.toml --preflight` for independent,
timestamped JSON checks while Codex stays open. `awaiting_shutdown` is expected;
any other failed check gives an unsuccessful exit. Preflight reads metadata,
creates no lock/journal, and confers no execution authority. Apply rechecks all
guards. Subprocess errors identify the executable and stage with an escaped,
bounded stderr excerpt. Stderr can contain sensitive data; use `umask 077` when
capturing reports.

`rehearse-codex-migration --config /absolute/policy.toml --workspace /absolute/absent-workspace`
explicitly creates plain and compressed synthetic stores (inputs at most 1 MiB
each) and a unique external backup subdirectory. Shared production migration
and recovery functions run with confined native writes, denied live-store reads
and networking, and isolated configuration. Only these fresh synthetic stores
receive the private concurrent-Codex capability; live apply's quiet guard is
unchanged. The rehearsal is bounded to ten minutes, preserves evidence on
failure, and tears down owned processes. Run it in a coordinated runtime slot.
It does not install or schedule anything, or authorize live migration.

The operator and its fixtures are implemented in Rust. The release artifact
includes SQLite; it uses the configured `zstd` executable and macOS `diskutil`, `lsof`, `codesign`, and
`sandbox-exec`. Native compatibility is currently proven for **Codex 0.153.4**;
a different binary/version needs a new compatibility proof and policy digest.

Create the journal directory with mode 0700 and the separate policy file with
mode 0600. The external backup directory must already exist on the expected
volume. All paths must use their canonical physical spelling. Example policy:

```toml
enabled = false
codex_home = "/Users/you/.codex"
codex_binary = "/Applications/ChatGPT.app/Contents/Resources/codex"
codex_sha256 = "REPLACE_WITH_VERIFIED_64_CHARACTER_SHA256"
zstd_binary = "/absolute/canonical/path/to/zstd"
backup_root = "/Volumes/YourDrive/Codex History Backups"
backup_volume_uuid = "REPLACE_WITH_VERIFIED_VOLUME_UUID"
journal_root = "/Users/you/.local/state/worktree-gc/archived-migrations"
grace_hours = 24
max_tasks = 4
max_source_bytes = 4294967296
max_raw_bytes_per_task = 32212254720
max_seconds = 1800
min_free_bytes = 32212254720
exclude_threads = []
```

Eligibility requires an archived **legacy leaf child**, complete nonconflicting
lineage with a known parent, archive/index/file inactivity beyond the grace
period, and no pin or explicit exclusion. A long-lived unarchived parent does
not retain an otherwise eligible child. Unarchived children and non-leaves
remain outside this policy. Plans report stored file bytes, not APFS-private
reclaim or predicted migration savings.

Apply serializes workers and honors recursive worktree-gc protections over the
whole native store (including index, sidecars and temporary files), backup and
journal surfaces. It revalidates canonical lease paths, rejects hardlinked
SQLite/index sidecars, and requires known physically external backup disks
disjoint from the source disks, including APFS physical-store resolution. It
verifies the external volume and read-back backup hash before and after migration, freshly rechecks the
exact child and file, invokes only native `migrate-rollouts --thread ID --apply`
with networking disabled, compares the latest checkpoint and continuation
records, and records file reduction separately from live filesystem free-space
change. Compressed inputs are streamed for verification; native decompression
and rewrite require additional local scratch headroom. The batch stops on the
first failed guard, time/byte/capacity bound, or unverified migration.

**History and recovery:** native migration can leave a legacy child's browsable
history empty while retaining its verified continuation. The untouched external
original remains the history recovery source. These backups contain sensitive
task data; choose a suitably secured external volume and retain them. The
operator never prunes them.

```sh
worktree-gc recover-codex-migration \
  --journal /absolute/journal-root/ENTRY.json \
  --destination /absolute/new-isolated-codex-home
```

Recovery verifies the physical volume and original hash, then creates a fresh
isolated home. First-party app-server startup registers the original; exact
read/unarchive/read calls must return nonempty identical history before success.
Networking is denied and native writes are confined to that isolated home.
It preserves the live store, including any later turns, and sends no model turn.
By default, recovery uses the exact native executable and SHA-256 recorded in
the original journal. After a Codex upgrade, an explicitly approved replacement
can be selected for isolated recovery:

```sh
worktree-gc recover-codex-migration \
  --journal /absolute/journal-root/ENTRY.json \
  --destination /absolute/new-isolated-codex-home \
  --recovery-codex-binary /absolute/verified/codex \
  --recovery-codex-sha256 APPROVED_SHA256
```

Both replacement options are required together. The replacement must pass the
same signature, exact-hash and supported-version checks, including fresh
verification around native registration. Original-byte verification and
read/unarchive/read history parity remain required. The JSON result records the
journal digest, original native identity, selected recovery identity and explicit
override. The journal, external original and live migration policy stay unchanged.
A successful isolated recovery qualifies that original with that executable;
qualification of additional native versions remains a separate code-and-test change.

Recovery's native history response is bounded at 256 MiB and each RPC at four
minutes within a thirty-minute recovery deadline. Larger responses fail with
the external original preserved; this limit does not establish recovery
throughput or coverage for the entire archived population.
Failed recovery retains diagnostic staging while keeping the requested final
destination retryable. Open the recovered task with Codex pointed at the returned
isolated home. A pending or
`recovery_required` journal pauses future apply batches for inspection. There
is intentionally no automatic retry or journal-acknowledgment switch.

The first unattended policy is **quiet-store only**: an active Codex client or
worker defers the batch. The native CLI has no atomic “still archived at this
timestamp” precondition. Pre/post index, file, and ownership checks therefore
complement its own writer coordination; a conflicting open/unarchive during
the operation is a stop/recovery condition. Activating a periodic invocation
and validating that quiet windows occur often enough are separate rollout
steps. Running this from inside an active Codex task will defer apply normally.

### Codex task-store compression health

`collect codex-sessions` keeps Codex's task store visible in the machine
coverage ledger without taking lifecycle authority away from Codex:

```sh
worktree-gc collect codex-sessions
worktree-gc collect codex-sessions --json
worktree-gc collect codex-sessions --codex-home ~/.codex --max-entries 20000
worktree-gc collect codex-sessions --profile large-context
```

The collector reads only task-index metadata, filenames, file metadata, the
explicit `local_thread_store_compression` config value, and the compression
marker. It never reads JSONL or Zstandard transcript contents. Indexed
`.jsonl` task paths are correlated with either their plain file or Codex's
native `.jsonl.zst` representation, with duplicate spellings failing closed.
When Codex uses `--profile`, pass the same profile name so the collector layers
`$CODEX_HOME/NAME.config.toml` over the base config. If profile files exist but
no selection is supplied, configuration health is reported as incomplete.

The local manifest separates live and archived tasks, plain and compressed
counts and physical-byte currencies, activity-age buckets, index/filesystem
correlation errors, separately measured unindexed rollout storage,
compression-marker age, and temporary artifacts. Missing or ambiguous files,
symlinks, incomplete bounded traversal, malformed or profile-ambiguous config,
or incomplete APFS evidence make the report incomplete.

This collector has no execution surface. It does not edit Codex configuration,
restart Codex, compress or decompress tasks, change archive state, or delete
files. Native Codex compression remains the recovery mechanism; this command
only explains whether that owner-managed mechanism is configured and what
physical state is present.

## Expiring protections

Use an expiring protection when a worktree or cache is intentionally idle but
still belongs to active work:

```sh
worktree-gc protect add /path/to/worktree --ttl 7d --reason "release rehearsal"
worktree-gc protect list
worktree-gc protect renew p-0123456789abcdef --ttl 7d
worktree-gc protect remove p-0123456789abcdef
```

Protections are recursive. Protecting a worktree also protects generated
directories and Cargo sweeps below it; protecting a generated directory keeps
an enclosing worktree from being removed. The default TTL is 7 days, and a
single lease is capped at 30 days so forgotten protections expire. Renew a
lease when the underlying intent is still active.

The registry is stored atomically at
`$XDG_STATE_HOME/worktree-gc/protections.json` (or
`~/.local/state/worktree-gc/protections.json`). Active protections and their
expiry are included in cleanup manifests. Cleanup reloads the registry before
each deletion or sweep and holds the registry lock through that mutation. A
protection created after planning but before the mutation lock is acquired
takes precedence; a concurrent `protect add` waits for an operation that has
already started.

## Scheduled cleanup

`worktree-gc scheduled` reads its roots and cleanup policy from
`$XDG_CONFIG_HOME/worktree-gc/config.toml` or
`~/.config/worktree-gc/config.toml`. Scheduled mode executes cleanup by
default; use `--dry-run` when validating a new configuration.

```toml
roots = [
  "/Users/me/Code",
  "/Users/me/Documents/sandboxd",
  "/Users/me/plugins",
]

[cleanup]
stale_days = 14
generated_days = 7
# Set true for a focused supervised cycle that should consider only the names
# listed in delete_generated. The default is false.
no_default_generated = false
# Add coarse rebuildable roots that are specific to your tools or workflows.
delete_generated = ["node_modules.partial-install"]
# Per-directory entries override generated_days and any tighter built-in window.
generated_windows = { ".next" = 7, ".turbo" = 7, target = 7, node_modules = 7, "node_modules.partial-install" = 7 }
generated_activity_only = true
check_in_use = true
cargo_lock_timeout_minutes = 30
# Requires cargo-sweep; omit to use only the built-in Cargo sweeps.
cargo_sweep_max_size = "50GB"

[cleanup.pull_requests]
# Optional GitHub lifecycle signal for whole-worktree retention. Requires an
# authenticated `gh` CLI and cleanup.check_in_use = true.
provider = "github"
merged_grace_days = 1

[ownership]
# "auto" preserves the native/libproc and global-lsof compatibility path.
# "privileged_helper" requires complete evidence from the installed helper and
# never falls back. "global_lsof" requests the legacy global snapshot directly.
macos_backend = "auto"
helper_socket = "/Library/Application Support/worktree-gc/run/ownership.sock"

[pressure]
# Optional hysteresis controller. Routine TTL cleanup still runs above this.
enter_free_space = "100GiB"
target_free_space = "150GiB"
generated_days = 1
stale_days = 7
# Opt in to age-independent coarse cleanup only when ownership evidence is
# complete and the whole source worktree is owner-free.
owner_free_generated = true

[history]
retention_days = 90
repository_refresh_days = 7
```

With `macos_backend = "privileged_helper"`, the initial plan, each actionable
routine repository, and each bounded pressure epoch use one helper request
containing that snapshot's exact candidate and worktree roots. If the socket is
unavailable, authentication or protocol validation fails, or the helper reports
incomplete evidence, the corresponding routine repository is skipped or the
pressure epoch stops. Strict helper mode never falls back to unprivileged
`libproc` or `lsof`; its root-owned global `lsof` snapshot is the required
backend, and configuration requires `cleanup.check_in_use = true`.
Aggregate execution metrics record the helper backend,
protocol version, helper executable SHA-256, requested-root count, observation
count, duration, completeness, and any refusal.

Two execution steps probe ownership again while they hold their own locks: the
Cargo profile reset, once it has the profile locks, and the final check before a
pull-request worktree removal. Both use the configured backend, so a step is
judged by the same evidence source that planned it. A profile kept for
incomplete evidence names the backend and its error in the run record.

The controller narrows routine and pressure requests to actionable worktree
roots. If a snapshot still exceeds the protocol's 2,048-root request bound, it
uses bounded batches, requires one protocol version and helper digest across
every batch, and rejects the entire epoch if any batch is incomplete. Missing
tombstone paths are omitted, while every other root-metadata error makes the
epoch incomplete.

The integrated client and helper use ownership protocol v2. Because v2 adds a
required helper-executable digest to complete responses, an evidence-only v1
helper is deliberately incompatible and causes strict mode to fail closed until
the root-owned helper and ordinary client are upgraded together.

`macos_backend = "auto"` is the backward-compatible default. It retains the
existing native macOS capture and `lsof` fallback behavior while a helper
installation is being supervised. Selecting `privileged_helper` is therefore a
separate explicit policy change after `worktree-gc-ownership-helper status` is
fully green.

`no_default_generated = true` has the same meaning as the CLI
`--no-default-generated` flag: scheduled cleanup considers only explicitly
configured `delete_generated` roots and disables built-in sweeps. This is useful
for bounded supervised pressure cycles that need to concentrate measurement on
a small set of high-value roots. `delete_generated` has the same meaning as
repeated CLI `--delete-generated` arguments. Every entry must be one literal
directory-name component.
`generated_windows` has the same meaning as repeated CLI
`--generated-window NAME=DAYS` arguments and applies to any active built-in
delete root or explicitly configured generated directory name. Build caches
(`.next`, `.turbo`, and `target`) otherwise use a tighter built-in window; other
names use `generated_days`.

Scheduled generated-directory measurement uses the existing collector's
completion strategy: within the unchanged 2,000,000-entry global budget, it
gives a candidate up to the existing 250,000-entry execution ceiling instead of
splitting the allowance equally among every candidate. The aggregate run manifest retains only root
identity and completion-attempt counts for ordering the next run. Less-attempted
roots go first, so a root larger than the per-root ceiling cannot monopolize every
night. A truncated attempt using only a small leftover allowance does not count
as a full turn. Roots larger than the per-root ceiling remain incomplete and
cannot be deleted; they need an explicitly scoped larger diagnostic inventory.

The next scheduled run reads the latest matching-root, matching-mode aggregate
manifest containing ordering progress. Intervening manual manifests without
that field are skipped. Dry runs have their own ordering history and cannot
advance the live schedule. An absent checkpoint starts a fresh rotation; invalid manifests are
reported and ignored. A root keeps its attempt count while its path, inode, and
modification time are unchanged. Device and filesystem numbers are left out of
that comparison because they are reassigned at boot, which would otherwise
restart the rotation after every restart. A replaced or rewritten root starts
fresh. Every candidate's bytes
are measured again, including previously complete roots. The ordering hints
grant no deletion authority: incomplete measurements, current-use checks,
protections, source checks and execution revalidation still fail closed. Neither
the schedule nor cleanup eligibility changes.

When `[cleanup.pull_requests]` is enabled, `worktree-gc` batches GitHub PR
queries by retained head-branch metadata through the authenticated `gh` CLI,
then requires an exact PR head-OID match. This finds squash- and rebase-merged
PRs without granting branch names deletion authority. An exact-head open pull
request retains its worktree even after the ordinary age window. A clean,
attached, non-current exact-head worktree becomes routine-removal eligible
after its pull request has been merged for `merged_grace_days`. The manifest
records the repository, PR number and URL, PR head name and OID, merge time,
observation time, and evidence completeness. Incomplete GitHub or
process-ownership evidence keeps the worktree. Execution freshly revalidates
Git identity, source status, PR state, ownership, and protections before `git
worktree remove`; it never uses `--force` and never deletes the local branch.
The equivalent one-off cleanup flag is `--github-merged-pr-grace-days DAYS`,
together with `--check-in-use`.

The Cargo lock timeout applies to each generated `target` directory. A
contended target is deferred to a later run, recorded under
`$XDG_STATE_HOME/worktree-gc/inbox` (or
`~/.local/state/worktree-gc/inbox`), and does not prevent the remaining
worktrees from being cleaned.

A run with a Cargo lock timeout deletes a `target` directory only while holding
its Cargo profile locks. A `target` with no `.cargo-lock` gives the run nothing
to hold, and a missing lock is not evidence that the directory is unused. Such
a directory is planned as report-only, with that reason, before any measurement
budget is spent on it. It does not keep a stale worktree that contains it from
being removed. If the locks disappear between planning and execution, execution
keeps the directory and records the refusal.

When `[pressure]` is configured, a scheduled run enters pressure mode when any
configured root has less than `enter_free_space` available. It continues
reclaiming pressure-only candidates until their filesystem reaches
`target_free_space`, which provides hysteresis instead of repeatedly crossing a
single threshold. Routine TTL candidates still run regardless of free space.

Free space is observed per filesystem. Before planning, the run observes each
configured root and each live worktree inside it. Generated candidates are
found by planning itself, so their filesystems are checked afterwards: a
candidate on a filesystem that was not yet observed, such as one behind a
nested mount, is observed then. If that filesystem is under pressure, the
candidates are classified once more with it included.

Pressure mode lowers generated-directory and clean-worktree windows to the
configured values. With `owner_free_generated = true`, pressure cleanup may
also remove a complete generated tree without waiting for its age window when
the ownership snapshot is complete and finds no open file, mapped file,
process cwd/root, or other vnode anywhere in the owning worktree. Incomplete
ownership evidence fails closed. This option requires
`cleanup.check_in_use = true`.

Dirty source does not by itself retain an ignored or untracked generated tree,
but tracked content and every existing recursive protection still do. Current
broad protections therefore remain broad until they are explicitly migrated
to the scoped model described in the RFC. Rebuildable directories are ordered
by expected rebuild cost (`.turbo`, `.next`, `target`, then `node_modules`)
across all repositories. Inside each rebuild-cost class, the controller prefers
the largest conservative APFS-private reclaim, then the largest observed
allocation, then the oldest activity. It refreshes and executes one exact
candidate at a time; clean worktrees come last.
The aggregate manifest records the policy, initial free-space observations,
which decisions exist only because of pressure, and final free space after an
executing run. It also records the path and SHA-256 of the file observed at the
`worktree-gc` executable path before planning. Matching this to an install receipt
requires replacing the installed program only while its job is idle;
manifests written by earlier builds have no `executable` field. When execution
declines a planned action, `execution_metrics.candidate_refusals` records the
candidate and the reason, and the run summary lists them. When Git refuses a
worktree removal, its exit status and error are
recorded, then independent routine and pressure cleanup continue. There is no
force retry or permission repair, and the failed checkout may be partially
removed. Errors establishing protection or ownership safety still retain their
existing fail-closed behavior. Decisions stay as
planned, while `generated_deletions` and `realized_reclaim_bytes` count what
was done. Generated delete decisions also record logical, allocated, and
APFS-private bytes, filesystem identity, evidence time, entries visited, and
whether the measurement completed. One sequential two-million-entry budget is
shared across the entire initial plan. One-off cleanup shares this budget with
at most 250,000 entries per candidate; scheduled cleanup uses the completion
rotation described above. Incomplete candidates remain visible and retained.
The controller checks live filesystem
availability after each deletion and stops once the target is reached.

For a supervised recovery, `execute-generated` consumes one dry-run manifest
and one exact candidate instead of translating approval into an ad hoc removal
command. The approval digest is the SHA-256 of the manifest bytes:

```sh
worktree-gc execute-generated \
  --config /absolute/path/to/config.toml \
  --manifest /absolute/path/to/dry-run.json \
  --approval-digest sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef \
  --candidate /absolute/path/to/worktree/chat/.next
```

The optional `--config` selects only the configured ownership backend for the
fresh execution snapshots. It does not import roots, pressure thresholds,
retention policy, or candidate authority from the config: the digest-bound
manifest and exact candidate remain the complete deletion boundary. Omitting
`--config` preserves the automatic backend.

The command accepts a measured owner-free routine or pressure deletion. It requires
complete ownership and APFS-private evidence, revalidates the candidate's
canonical path and filesystem identity, verifies the exact Git HEAD and
porcelain status digest, rejects tracked content and current protections, and
takes a fresh ownership snapshot inside the protection guard immediately
before mutation. It atomically
renames the candidate into a digest-bound quarantine below the repository Git
common directory, verifies the renamed inode, removes only that quarantine,
and writes a structured execution result next to the approved manifest.
Pressure candidates additionally recheck live free space immediately before
quarantine and remain in place when the approved pressure target is already
satisfied. Routine candidates must already be delete decisions in the approved
manifest and do not depend on an active pressure policy.
Ownership refusals write a timestamped structured sidecar beside the requested
execution result. The sidecar preserves the snapshot backend, completeness,
matched worktree or candidate path, refusal stage, and PID and evidence kind
when the backend provides them, so a short-lived owner remains diagnosable
after it exits.
An intact digest-bound quarantine interrupted after rename and before removal
can be resumed with the same command and approval. Identity or measurement
drift, including partial removal, fails closed and requires a new recovery
boundary. A `target/` candidate additionally requires the dry-run manifest's
Cargo lock timeout and existing Cargo profile locks. Its guarded ownership
snapshot is taken immediately before waiting for those locks, which are then
held across the final identity, measurement, source, and pressure
revalidation, quarantine, and deletion. While those locks are held, process
ownership is matched to the exact `target/` candidate: a process using a
sibling generated tree does not pin this target. Generated trees without an
equivalent toolchain lock retain the conservative worktree-wide ownership
guard.

Each scheduled run writes the normal per-repository manifests and a structured
aggregate manifest. Aggregate manifests are retained for the configured
history window. Query them with:

```sh
worktree-gc history
worktree-gc inbox
```

The inbox reports deferred Cargo sweeps, old dirty worktrees, and generated
directories protected by open handles or tracked files. It is intentionally a
review surface; cleanup decisions remain manifest-driven.

Repository discovery uses `.git` markers while pruning generated trees, then
caches the owning-repository index for `repository_refresh_days`. Use
`worktree-gc scheduled --refresh-repositories --dry-run` after adding or moving
repositories when you want the index refreshed immediately. Generated
directory discovery uses Git's index and collapsed ignored/untracked directory
views; it does not recursively stat every file in a worktree.

## Releases

The first crate version must be published manually. After that, configure
crates.io Trusted Publishing for this repository:

- repository owner: `wycats`
- repository name: `worktree-gc`
- workflow filename: `publish.yml`
- environment: `release`

Once trusted publishing is configured, bumping `package.version` on `main`
publishes that version to crates.io automatically. The publish workflow skips
Cargo metadata-only changes when the version is unchanged, and also skips a
version that is already present on crates.io.

After a successful publish, the workflow creates and pushes the matching Git
tag, such as:

```sh
v0.1.0
```

That tag triggers the release workflow, which builds Linux, macOS, and Windows
archives for GitHub Releases.

The release workflow builds Linux, macOS, and Windows archives using
`cargo-binstall`'s default GitHub release layout, with asset names like
`worktree-gc-x86_64-unknown-linux-gnu-v0.1.0.tgz`. macOS archives additionally
include the evidence-only `worktree-gc-ownership-helper` binary.
