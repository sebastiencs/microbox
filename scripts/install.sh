#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PREFIX="${PREFIX:-$HOME/.local}"
BINDIR="$PREFIX/bin"
MUSL_TARGET="${MUSL_TARGET:-$(uname -m)-unknown-linux-musl}"
unset CARGO_TARGET_DIR

cd "$REPO_ROOT"

cargo build --release --workspace
cargo build --release --target "$MUSL_TARGET" --manifest-path crates/microbox-init/Cargo.toml
cargo build --release --target "$MUSL_TARGET" --manifest-path crates/microbox-wl-proxy/Cargo.toml
cargo build --release --target "$MUSL_TARGET" --manifest-path crates/microbox-portal/Cargo.toml
cargo build --release --target "$MUSL_TARGET" --manifest-path crates/microbox-xwm/Cargo.toml
cargo build --release --target "$MUSL_TARGET" --manifest-path crates/microbox-pw-proxy/Cargo.toml

install -Dm755 "$REPO_ROOT/target/release/microbox" "$BINDIR/microbox"
install -Dm755 "$REPO_ROOT/target/release/microbox-vmm" "$BINDIR/microbox-vmm"
install -Dm755 "$REPO_ROOT/crates/microbox-init/target/$MUSL_TARGET/release/microbox-init" "$BINDIR/microbox-init"
install -Dm755 "$REPO_ROOT/crates/microbox-wl-proxy/target/$MUSL_TARGET/release/microbox-wl-proxy" "$BINDIR/microbox-wl-proxy"
install -Dm755 "$REPO_ROOT/crates/microbox-portal/target/$MUSL_TARGET/release/microbox-portal" "$BINDIR/microbox-portal"
install -Dm755 "$REPO_ROOT/crates/microbox-xwm/target/$MUSL_TARGET/release/microbox-xwm" "$BINDIR/microbox-xwm"
install -Dm755 "$REPO_ROOT/crates/microbox-pw-proxy/target/$MUSL_TARGET/release/microbox-pw-proxy" "$BINDIR/microbox-pw-proxy"
