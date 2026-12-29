#!/bin/sh
# Tests every language, runs the examples of README.md, and connects every language with every other. First run build.sh.
#
# Needs cargo, a C++ compiler, python3, Go, node, and a JDK of version 22 or later (JAVA_HOME or the PATH says where).
# CHROME names a browser. Without it, the browser is left out. The tests of the C interface belong to cargo test.
set -eu
cd "$(dirname "$0")"
here=$PWD
target=${CARGO_TARGET_DIR:-$here/../target}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
bin=${JAVA_HOME:+$JAVA_HOME/bin/}
case $(uname) in
    Darwin) library=libhapteron_c.dylib; system="-framework Security -framework CoreFoundation" ;;
    *) library=libhapteron_c.so; system="-lpthread -ldl" ;;
esac
export HAPTERON_LIBRARY="$here/lib/$library" HAPTERON_CLASSES="$work/classes" JAVA="${bin}java"

say() { printf '\n== %s\n' "$1"; }

say "the programs of cargo"
(cd .. && CARGO_TARGET_DIR="$target" cargo build --release -p hapteron-cli -p hapteron-samples)
export HAPTERON="$target/release/hapteron" HAPTEROND="$target/release/hapterond"

say "constants"
python3 check_constants.py

say "C++"
for name in test peer; do
    # shellcheck disable=SC2086
    ${CXX:-c++} -std=c++17 -O2 -Wall -Wextra -I c -I cpp "cpp/$name.cpp" lib/libhapteron_c.a $system -o "$work/cpp-$name"
done
"$work/cpp-test"

say "Python"
(cd python && python3 -m unittest test_hapteron)

say "Go"
(cd go && test -z "$(gofmt -l .)" && go vet ./... && go test -count=1 . && go build -o "$work/go-peer" ./peer)

say "Java"
"${bin}javac" --release 22 -Xlint:all -Xlint:-restricted -d "$work/classes" java/src/hapteron/*.java
"${bin}javac" -cp "$work/classes" -Xlint:all -d "$work/classes" java/test/hapteron/*.java
"${bin}java" -ea --enable-native-access=ALL-UNNAMED -cp "$work/classes" hapteron.HapteronTest

say "TypeScript"
(cd typescript && npm install --no-audit --no-fund && npm run check && npm run build && npm test)

say "examples"
CARGO_TARGET_DIR="$target" python3 examples.py "$work"

say "every language with every other"
python3 interop.py "rust='$target/release/peer'" "cpp='$work/cpp-peer'" "python=python3 python/peer.py" \
    "go='$work/go-peer'" \
    "java='$JAVA' --enable-native-access=ALL-UNNAMED -XX:TieredStopAtLevel=1 -cp '$work/classes' hapteron.Peer" \
    "typescript=node typescript/test/peer.ts"
