# Existing machine-maintenance adapters

This directory is the versioned source for the existing Rust history adapter,
its SDK archive driver, and the exact-batch archive/restore helper. These are
separate programs with separate recovery contracts, not additional nightly
collectors. They retain their own lockfiles and macOS deployment assumptions;
building the public `worktree-gc` crate does not silently install or run them.

Machine-specific paths and qualified identities live in a private
`deployment.json` beside each installed Rust helper. The history adapter passes
that exact configuration path to its SDK driver. Runtime state, qualified
application workers, archive manifests, credentials, checkpoints and restore
receipts remain at their existing deployment locations and are not included
here. This is not an automatic enrollment or portable installation interface:
each configured worker, store and archive still needs its existing qualification.

The versioned example is disabled. A real configuration must be a canonical,
regular file owned by the running user, with no group/other permissions. Missing,
disabled, malformed or publicly readable configuration refuses operation; there
is no discovery or internal-storage fallback. Keep real configurations outside
the checkout. Moving an existing installation to this source requires carrying
forward its exact values, preserving checkpoints, and qualifying the delivery.

`history-maintenance check-deployment` and `archive-restore check-deployment`
validate configuration without starting maintenance or touching archives. This
does not establish that a worker, volume or database is qualified; normal
operations retain their independent runtime identity checks.

| Component | Operation | Deployment boundary |
| --- | --- | --- |
| `history` | Existing 15-minute/login/mount LaunchAgent; Rust mount/status adapter and JavaScript SDK driver | Replace only at an idle cycle-lock boundary. Keep the job, permissions, checkpoints, registered application workers and archive identities. Refresh the idle registration after replacing the executable. |
| `archive-restore` | User-approved exact file batches | Verify external restoration and fresh source/current-use evidence before retiring originals. Historical archive packages keep their own restore helper. Never update or delete them implicitly. |

Run `maintenance/check.sh` with an explicit `CARGO_TARGET_DIR` on available build
storage. Archive creation and its restore fixtures require Homebrew `zstd` at the
standard macOS prefix (`/opt/homebrew` on Apple Silicon, `/usr/local` on Intel).
The macOS CI job installs and checks that dependency before this same entry point. It checks both Rust packages,
private-configuration boundaries and the retained driver scheduling tests.
The history adapter needs a recent Rust compiler supporting its pinned lockfile;
this does not raise the main crate's compiler requirement. Tests do not launch
the production schedule or archive real history. The archive helper's unit tests
do not replace restore qualification: retain the full extraction/content/
metadata proofs for each approved batch.

### Archive metadata verification

Full restore verification compares entry paths, file bytes, hard-link topology,
symlink targets, mode, numeric ownership, nanosecond modification time, all BSD
file flags, all extended-attribute names and raw-byte digests, and Darwin extended
ACL text. Metadata reads do not follow symlinks. The source stamp also binds these
fields; only each top member's change time is omitted so the guarded retirement
rename can preserve the stamp. Legacy proofs without a restoration contract are
explicitly refused for retirement: reverify with this helper, or use the archive's
bundled legacy helper under its original approval. This is a proof-version boundary,
not evidence that the source changed. Legacy restoration keeps its original
AppleDouble behavior. Birth/creation time, access time, clone extent
sharing and kernel change time are not restoration guarantees.

`verify BATCH SCRATCH` retains Apple's AppleDouble extraction. The explicit
`verify-pax BATCH SCRATCH` instead rehearses supported tar PAX metadata restoration
with `--acls --xattrs --fflags --no-mac-metadata`. It performs the same **full**
comparison, never ignores a tar error, and records restoration contract version 1
and the `pax` extraction mode only on success. `restore` reuses the proof's mode;
old proofs without a contract keep AppleDouble behavior. Unknown contract versions
and PAX proofs with only sampled restoration are refused. `verify-stream` cannot
qualify the PAX mode. No mode automatically retries or relaxes a failed comparison.

This is a qualification option, not a promise that every macOS attribute can be
recreated. On the qualified macOS host, historical `com.apple.provenance` bytes
changed during both AppleDouble and PAX extraction. That observation does not
establish a universal macOS limitation. Strict verification still rejects it.

Full `verify` or `verify-pax` may explicitly append `--report-provenance` to accept
only changed or added-on-restore values of the exact `com.apple.provenance` name.
Omitted-on-restore provenance remains a failure. Every other attribute—including
quarantine, FinderInfo, ResourceFork, other `com.apple.*` names and provenance-like
prefixes—remains exact, as do ACLs, flags, timestamps and the rest of the contract.
Original attributes are never written or stripped; no trust or security setting
changes. Original provenance and its absence remain strictly bound into the source
stamp, so source drift still refuses retirement.

This opt-in records restoration contract version 2 and policy
`report-changed-or-added`. Every difference is streamed to a private JSONL report
with exact relative-path bytes, classified source/restored presence, lengths,
raw value bytes in hex and SHA-256 digests. The proof pins the report filename,
length, count and SHA-256; restore and retire check the report before proceeding.
Keep that report with the archive and proof. A 4-KiB provenance-value limit,
512-MiB report limit and one-million-record limit refuse verification instead of
truncating evidence. Sampled `verify-stream` proofs cannot enable this policy,
and unknown policy fields or contract versions are rejected. The report preserves
the historical opaque value without claiming that restore recreates its OS identity.

Ordinary xattr reads, including ResourceFork, refuse values larger than 16 MiB rather than
allocate unbounded buffers; name lists and ACL text are bounded to 1 MiB. Apple's
archive creation may omit literal user files whose names start with `._`; the full
entry comparison refuses those archives. These refusals require another preservation
decision, not original removal. Compact tests exercise resource forks, FinderInfo,
ACL inheritance, flags, binary xattrs, dangling/read-only links and unchanged
outside targets; each actual batch still needs its own successful restore proof.
Disposable-tree cleanup can clear user immutable/append flags without following
symlinks, but refuses to clear flags on multiply linked entries because another
link may be outside that tree.

The two application workers remain qualified by their owning VS Code source and
installed-package hashes. An everyday profile may name a private
`maintenanceQualification` receipt for a separately qualified maintenance worker.
It must bind the loaded capture-worker hash, schema version and fingerprint, and
the same native lock-library and loader hashes. The driver checks the worker bytes before use
and refuses changed files during a cycle. This permits a compatible maintenance
improvement without replacing the loaded extension; it does not authorize a new
format or bypass capture compatibility qualification. An absent receipt setting
keeps the installed worker. A source-only driver test cannot establish their
publication/replay/concurrency behavior. Preserve those fixtures and qualification
receipts when delivering a driver change.

An everyday qualification may also include a `hostClient` with `path`, `sha256`,
`sourceHead`, and `sourceDiffSha256`. Bundle that client's exact qualified SDK
source with `history/bundle-client.mjs SOURCE OUTPUT ESBUILD_MODULE ZOD_PACKAGE`,
using existing build dependencies; the Zod version must match the SDK exactly.
Keep the bundle beside the qualified worker and
native loader, and retain its build-input manifest and real-worker acceptance.
The driver verifies its bytes and source identity rather than importing from a
development checkout's regenerable dependencies. Legacy qualifications retain
their original source checks; no failed import silently selects another runtime.

A qualified receipt may opt into `valueCollection` with `maxSlices: 16` and
`maxDurationMs: 250`. This shares one temporary reference scan across bounded,
separately committed slices; it requires a worker qualified for that behavior.
The time budget is checked between slices, not a hard deadline for a scan or a
SQLite operation. The one-value oversized fallback stays at one slice. Workers
without this receipt field keep the existing collection behavior.

For deployment, record the source commit and built hashes beside the existing
local activation/rollback record, including the private configuration hash.
Ship the history driver's `deployment.mjs` and `qualified-worker.mjs` alongside it. Installed files are release copies of this
source, not a second place to develop fixes. Validate the actual background run
and its result; report-only profile coverage is distinct from automatic archival.

The history catch-up policy gives a store above its 4-GiB working target a
600-second work budget, otherwise 180 seconds. It does not shorten catch-up at
8 GiB. An explicit shorter profile budget still wins. This uses
the existing 900-second schedule and lock, checks time between bounded SDK
operations, and leaves active capture protections, publication limits and quotas
unchanged. Sustained success requires measuring full scheduled intervals and
actual working-file shrink; passing fixtures alone do not establish it.

The private everyday `archiveGiB` is a positive whole-GiB allowance that must
match the SDK's revision-controlled archive policy. It funds existing archive
allocation, planned growth, and conservative transaction-journal scratch, rather
than only the final archive file. Size it for the expected retained history and
temporary journal; increasing it does not allocate those bytes or relax the SDK's
physical-free-space and active-capture reserves. A finite archive still requires
capacity monitoring; this allowance is not an unlimited retention promise.
On a quota or free-space refusal, the driver can halve a pending publication
group to reduce journal scratch. All SDK admission checks still apply. A
single-request capacity refusal leaves the request pending and reports the
failure; it never becomes an oversized-request skip.

The archive helper does not yet acquire `worktree-gc` protection-registry locks.
Keep that gap explicit and check protections during supervised batch preparation;
do not claim a lease automatically governs retirement through this helper.

## Completed trial retention

External build storage is working space with a finite budget. Moving a trial
there does not give its outputs indefinite retention. VM guests are not ordinary
generated build directories: the scheduled collector has no guest-lifecycle or
evidence-export authority. Adding their parent to the nightly roots does not
establish a safe cleanup policy.

Use the trial owner's existing run and closeout records, without another job:

- Keep the active trial and one accepted baseline or rollback guest set. Until
  a replacement is accepted, preserve the previous baseline. Additional sets
  need a named comparison, unresolved defect, or exact replay requirement, an
  owner, and a review date. A review date is not deletion authorization.
- Keep compact reports, transcripts, logs, source revisions, artifact hashes,
  and reproduction instructions separately from runnable guests. Export and
  verify unique guest edits, history, or other necessary data before releasing
  a guest. Logs alone do not establish that all guest data is recoverable.
- Reuse a qualified artifact cache on the same filesystem; record every live
  guest or launcher reference before retiring any cache or image generation.
- At normal trial completion, record confirmed process exit, the exact retained
  and releasable paths, preservation evidence, and the next review condition.
  Retire released guests through their owning runtime where supported, or use
  the existing verified exact-batch archive workflow when full restoration is
  required. This policy does not authorize deleting existing trials.
- Before the next trial, check the expected incremental allocation and temporary
  peak against both the build volume and its physical backing volume, leaving
  the configured reserve. A fixed free-space minimum alone is insufficient.
  Apply a refusal to that new trial, not unrelated source work or running jobs.

Measure `worktree-gc inventory` allocation and APFS-private bytes separately.
Clones can make summed directory sizes much larger than actual reclaim; the
private-byte sum is a lower bound, not a prediction of peak growth or the space
released by deleting a whole clone family. Read free space again after retirement.
Enroll an existing Maintainer `currentFullGuestSets` retention record in the
private `[reports].maintainer_retention` configuration to include its family in
normal nightly reporting. Membership, reasons and closeout conditions are read
from that owner record each time; do not maintain a second family index. Cache
and baseline references remain explicitly retained. This pilot is advisory:
stopped trials, compact exports, source flags and elapsed review dates never
authorize retirement. Other record shapes are reported as unsupported until
their actual contract is supported. The standalone `collect families` command
remains available for retrospective verification/recovery evidence. Neither
report replaces the existing exact-batch approval or original recovery contract.
Deleting files within a sparse disk image can free reusable space inside the
image without returning the same space to its physical backing volume. Image
compaction is a separate, coordinated lifecycle operation, not routine closeout.
