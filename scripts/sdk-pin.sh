#!/usr/bin/env bash
# Print the SDK checkout ref (vX.Y.Z) from this repo's go.mod require line.
#
# Why fail instead of falling back: agent release assets are **attested
# shipping binaries** installed onto user machines. Before 2026-11-17,
# release.yml / ci.yml checked out the SDK without a ref, meaning "the v0.1.0
# tarball was built from whatever SDK main was then" -- the exact bytes could
# not be rebuilt afterward, and the attestation only proved an unreproducible
# build.
#
# Usage: sdk-pin.sh          # print vX.Y.Z; placeholder/missing exits 1
#        sdk-pin.sh --check  # validate only, do not print
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
GOMOD="$ROOT/go.mod"

[ -f "$GOMOD" ] || { echo "错误: 找不到 $GOMOD" >&2; exit 1; }

if grep -qF 'v0.0.0-00010101000000-000000000000' "$GOMOD"; then
    echo "错误: go.mod 的 SDK require 仍是占位伪版本(v0.0.0-00010101000000-...)。" >&2
    echo "      agent 的出货二进制不得基于浮动 SDK 构建:请改成已发布的 vX.Y.Z 版本。" >&2
    exit 1
fi

v="$(sed -n 's/.*Daedalusys\/daedalus-sdk v\([0-9.]*\).*/\1/p' "$GOMOD" | head -n1)"
if [ -z "$v" ] || [ "$v" = "0.0.0" ]; then
    echo "错误: go.mod 里找不到 SDK 的语义化版本(require 行:'$v')。" >&2
    exit 1
fi
[[ "$v" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || {
    echo "错误: SDK 版本形态非法:'$v'(需 x.y.z)" >&2
    exit 1
}

if [ "${1:-}" = "--check" ]; then
    echo "OK: SDK 钉在 v$v"
else
    echo "v$v"
fi
