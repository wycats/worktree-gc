#!/bin/sh
# Run from a checkout; the caller chooses and admits its build-output location.
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
: "${CARGO_TARGET_DIR:?Set CARGO_TARGET_DIR to an available build-output directory}"
for package in history archive-restore; do
  cargo fmt --manifest-path "$root/$package/Cargo.toml" --check
  cargo test --manifest-path "$root/$package/Cargo.toml" --locked
  cargo clippy --manifest-path "$root/$package/Cargo.toml" --locked --all-targets -- -D warnings
  cargo build --manifest-path "$root/$package/Cargo.toml" --locked --release
done
node --test "$root/history/maintenance.test.mjs" "$root/history/budget.test.mjs" "$root/history/deployment.test.mjs" "$root/history/qualified-worker.test.mjs"
