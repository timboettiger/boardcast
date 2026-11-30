#!/usr/bin/env bash
# Builds a slim Retro68 for Boardcast: the 68k compiler, Rez, the hfsutils
# and the Multiversal Interfaces; no PowerPC, no Carbon, no sample apps.
#
#   packaging/macintosh/ci/build-retro68.sh DIR
#
# leaves the toolchain in DIR/toolchain, so `make mac RETRO68=DIR` works.
# Needs (Ubuntu): build-essential cmake ninja-build bison flex texinfo ruby
# libgmp-dev libmpfr-dev libmpc-dev and Boost (filesystem, program_options,
# wave, thread, regex, test).
set -euo pipefail

DIR=$(mkdir -p "${1:?usage: build-retro68.sh DIR}" && cd "$1" && pwd)
REV=${RETRO68_REV:-a4a389c41e90b1095a40ccf13f28678b6cfbba86}   # tested with this commit
SRC="$DIR/src"

# Only the pinned commit, without history
if [ ! -d "$SRC/.git" ]; then
    git init -q "$SRC"
    git -C "$SRC" remote add origin https://github.com/autc04/Retro68.git
fi
git -C "$SRC" fetch -q --depth 1 origin "$REV"
git -C "$SRC" checkout -q --force FETCH_HEAD
git -C "$SRC" submodule update -q --init --depth 1

# The sample and test apps are not needed for building Boardcast
sed -i.orig -E '/add_subdirectory\((Samples|TestApps)/d' "$SRC/CMakeLists.txt"

mkdir -p "$DIR/build"
cd "$DIR/build"
"$SRC/build-toolchain.bash" --prefix="$DIR/toolchain" --no-ppc --no-carbon \
    --multiversal --ninja --clean-after-build

# Smaller for the cache: documentation and debugger scripts are not needed
rm -rf "$DIR/toolchain/share/doc" "$DIR/toolchain/share/info" "$DIR/toolchain/share/man"
find "$DIR/toolchain" -name '*-gdb.py' -delete
cd "$DIR" && rm -rf build src
du -sh "$DIR/toolchain"
