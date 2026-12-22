#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
cargo fmt --all -- --check
python3 -B scripts/test_identity_channel.py
python3 -B scripts/check_docs.py
for features in '' inbound axum actix-web inbound,cluster,config-toml config-toml inbound,config-toml outbound,config-toml inbound,outbound,cluster,config-toml; do
  echo "Testing features [$features]"
  cargo test --locked --no-default-features --features "$features"
done
cargo clippy --all-targets --all-features --locked -- -D warnings
cargo test --locked --all-features
cargo build --locked --examples --all-features
RUSTDOCFLAGS="-D warnings" cargo doc --locked --no-deps --all-features
manifest=tests/consumer/Cargo.toml
cargo fmt --manifest-path "$manifest" --check
for features in '' inbound; do
    cargo run --locked --manifest-path "$manifest" --features "$features"
    cargo tree --locked --manifest-path "$manifest" --features "$features" --edges normal
done
