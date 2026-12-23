#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
root=$(realpath -m "${1:?artifact directory}")
mkdir "$root"
sha256sum fuzz/Cargo.lock >"$root/lock"
cargo +nightly metadata --locked --manifest-path fuzz/Cargo.toml --format-version 1 >"$root/metadata.json"
for target in headers control identity reload; do
    mkdir "$root/$target"
    cp -r "fuzz/seeds/$target" "$root/$target/corpus"
    timeout 1800 cargo +nightly fuzz run --target-dir "${TG_FUZZ_BUILD:-$root/build}" "$target" "$root/$target/corpus" -- \
      -artifact_prefix="$root/$target/" -seed=104729 -timeout=5 -rss_limit_mb=1024 \
      -max_len=8192 -max_total_time="${FUZZ_SECONDS:-30}" -print_final_stats=1 >"$root/$target/log" 2>&1 || { tail -n 80 "$root/$target/log" >&2; exit 1; }
    sha256sum -c "$root/lock"
    touch "$root/$target/completed"
done
