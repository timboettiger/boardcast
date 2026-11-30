#!/usr/bin/env bash
# Builds the classic Mac files and packs them for a release:
#
#   packaging/macintosh/ci/package.sh RETRO68-DIR
#
# gives boardcast-classic-mac-68k.dsk and boardcast-classic-mac-68k-macbinary.zip
# in the repository root. RETRO68-DIR holds toolchain/ (Retro68-build).
set -euo pipefail

R=$(cd "${1:?usage: package.sh RETRO68-DIR}" && pwd)
cd "$(dirname "$0")/../../.."

make mac RETRO68="$R"
"$R/toolchain/bin/hmount" build/mac/Boardcast-System7.dsk >/dev/null
"$R/toolchain/bin/hls" -l
"$R/toolchain/bin/humount" >/dev/null
cp build/mac/Boardcast-System7.dsk boardcast-classic-mac-68k.dsk
rm -f boardcast-classic-mac-68k-macbinary.zip
(cd build/mac && zip -q -j ../../boardcast-classic-mac-68k-macbinary.zip \
    Boardcast.bin BoardcastBackground.bin BoardcastStrip.bin ../../LICENSE)
