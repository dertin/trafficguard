#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
manifest=tests/consumer/Cargo.toml

check_format() {
    cargo +nightly fmt --all -- --check
    cargo +nightly fmt --manifest-path "$manifest" --check
    cargo +nightly fmt --manifest-path fuzz/Cargo.toml --check
}

check_clippy() {
    cargo +nightly clippy --all-targets --all-features --locked -- -D warnings
}

check_stable() {
    export RUSTUP_TOOLCHAIN=stable
    python3 -B scripts/test_identity_channel.py
    python3 -B scripts/check_docs.py
    for features in '' inbound axum actix-web inbound,cluster,config-toml config-toml inbound,config-toml outbound,config-toml inbound,outbound,cluster,config-toml; do
        echo "Testing features [$features]"
        cargo test --locked --no-default-features --features "$features"
    done
    cargo test --locked --all-features
    cargo build --locked --examples --all-features
    RUSTDOCFLAGS="-D warnings" cargo doc --locked --no-deps --all-features
    for features in '' inbound; do
        cargo run --locked --manifest-path "$manifest" --features "$features"
        cargo tree --locked --manifest-path "$manifest" --features "$features" --edges normal
    done
}

case "${1:-all}" in
    fmt) check_format ;;
    clippy) check_clippy ;;
    stable) check_stable ;;
    all) check_format; check_clippy; check_stable ;;
    *) echo "Usage: $0 [fmt|clippy|stable|all]" >&2; exit 2 ;;
esac
