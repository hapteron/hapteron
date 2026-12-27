#!/bin/sh
# Builds the C library for this machine and the WebAssembly file, and puts them where the bindings look for them.
# Needs cargo, and for WebAssembly: rustup target add wasm32-wasip1
set -eu
cd "$(dirname "$0")/.."
target=${CARGO_TARGET_DIR:-target}
# Without this, the files would contain the paths of this machine, and with them the name of its user.
export RUSTFLAGS="--remap-path-prefix=$HOME=home --remap-path-prefix=$PWD=hapteron ${RUSTFLAGS:-}"
export CFLAGS="-ffile-prefix-map=$HOME=home ${CFLAGS:-}"
# So that the library also runs on older systems than this one
export MACOSX_DEPLOYMENT_TARGET="${MACOSX_DEPLOYMENT_TARGET:-11.0}"

# With musl, the C library of Alpine, Rust makes no shared library without this. Python and Java need one.
native=
case $(rustc -vV) in *-musl*) native="-C target-feature=-crt-static" ;; esac
RUSTFLAGS="$RUSTFLAGS $native" cargo build --release -p hapteron-ffi
mkdir -p bindings/lib
for name in libhapteron_c.a libhapteron_c.dylib libhapteron_c.so hapteron_c.dll hapteron_c.lib; do
    if [ -e "$target/release/$name" ]; then cp "$target/release/$name" bindings/lib/; fi
done
if [ "$(uname)" = Darwin ]; then
    # The library is found where it lies, not where it was built.
    install_name_tool -id @rpath/libhapteron_c.dylib bindings/lib/libhapteron_c.dylib
    codesign -f -s - bindings/lib/libhapteron_c.dylib 2> /dev/null
fi

# The Go package brings its own copy, because a Go module cannot refer to files outside of it.
mkdir -p bindings/go/lib
cp bindings/c/hapteron.h bindings/lib/libhapteron_c.a bindings/go/lib/

# JavaScript adds its functions to the table of the library: see Place.withSignature.
export RUSTFLAGS="$RUSTFLAGS -C link-arg=--export-table -C link-arg=--growable-table"
cargo build --release -p hapteron-ffi --no-default-features --target wasm32-wasip1 --config 'profile.release.strip=true'
mkdir -p bindings/typescript/src
cp "$target/wasm32-wasip1/release/hapteron_c.wasm" bindings/typescript/src/hapteron.wasm
ls -l bindings/lib bindings/typescript/src/hapteron.wasm
