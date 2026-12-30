#!/bin/bash
# Сборка голосового модуля для нового Discord: ../dvp/nc-voice.dll. Нужны Rust (официальный набор, папка ~/.rust-nc) и компоновщик Visual Studio 2022.
# bash build.sh [test] — с test ещё и прогнать проверки модуля.
set -e; cd "$(dirname "$0")"
export CARGO_HOME="${CARGO_HOME:-$HOME/.rust-nc/home}" CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$HOME/.rust-nc/target}" CARGO_BUILD_JOBS="${JOBS:-4}"
export PATH="$HOME/.rust-nc/bin:$PATH" RUSTFLAGS="-C target-feature=+crt-static --remap-path-prefix=$(cygpath -w "$HOME")=~"
[ "$1" = test ] && cargo test --release --lib
cargo build --release
cp "$CARGO_TARGET_DIR/release/nc_voice.dll" ../dvp/nc-voice.dll; ls -la ../dvp/nc-voice.dll | awk '{print $5, $9}'; sha256sum < ../dvp/nc-voice.dll | cut -c1-64 | tr a-f A-F
[ "$1" = test ] && { cargo build --release --example actor; "$CARGO_TARGET_DIR/release/examples/actor.exe" "$(cygpath -w "$PWD/../dvp/nc-voice.dll")"; }
exit 0
