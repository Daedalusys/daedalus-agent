#!/usr/bin/env bash
# check-release-assets.sh -- release asset gate: after packaging and **before
# uploading to the release**, assert that dist/ has all assets and that the
# in-package layout is correct. Any violation exits 1 and prints each missing item.
#
# Usage: check-release-assets.sh <dist-dir> <version>
#   <dist-dir>: goreleaser output directory (usually ./dist)
#   <version>  : version string, usually without a leading v (e.g. 0.1.0); any
#                snapshot form passed here still matches
#
# Matching rule (prefix + exact, two tiers):
#   - First match candidates by prefix: filenames of the form
#     daedalus-agent_<token>_linux_<arch>.tar.gz, where <token> equals the
#     given <version> or is a prefix of it (or vice versa). This way
#     goreleaser's snapshot version shape (which varies and is not hardcoded
#     in this repo's scripts/tests) need not be pinned.
#   - But when the passed <version> does **not** contain snapshot (it is an
#     exact release version), accept only filenames exactly equal to
#     daedalus-agent_<version>_linux_<arch>.tar.gz -- otherwise "0.1.0" would
#     match "0.1.0-SNAPSHOT-xxx" as a real release (false green).
#
# In-package layout (matched against full tar -tzf paths, not guessed after
# extraction): every tarball must contain both <pkg>/bin/daedalus-agent and
# <pkg>/scripts/install.sh -- install.sh travels with the package, so machines
# do not scatter scripts; the range harness finds it via '*/scripts/*' too.
#
# Exit codes: 0 = all present; 1 = missing items (printed one by one, never a
# bare "assets incomplete").
set -uo pipefail

DIST="${1:-}"
VERSION="${2:-}"

if [ -z "$DIST" ] || [ -z "$VERSION" ]; then
    echo "用法: check-release-assets.sh <dist-dir> <version>" >&2
    exit 1
fi
if [ ! -d "$DIST" ]; then
    echo "check-release-assets: 缺 dist 目录: ${DIST}" >&2
    exit 1
fi

missing=0

# report <message> -- record one missing item (printed to stdout so CI logs and self-tests can capture it).
report() {
    echo "check-release-assets: $*"
    missing=1
}

# version_is_snapshot <version> -- whether the version is snapshot-shaped (case-insensitive).
version_is_snapshot() {
    case "$(printf '%s' "$1" | tr '[:upper:]' '[:lower:]')" in
        *snapshot*) return 0 ;;
        *) return 1 ;;
    esac
}

# token_matches <token> <version> -- whether a candidate tarball's version token matches.
#   - exact equality -> match;
#   - only snapshot-shaped versions allow loose prefix matching either way;
#     an exact version (without snapshot) must match exactly, or a snapshot
#     tarball would impersonate a real release (false green).
token_matches() {
    local token="$1" version="$2"
    if [ "$token" = "$version" ]; then
        return 0
    fi
    version_is_snapshot "$version" || return 1
    local t v
    t="$(printf '%s' "$token" | tr '[:upper:]' '[:lower:]')"
    v="$(printf '%s' "$version" | tr '[:upper:]' '[:lower:]')"
    case "$v" in "$t"*) return 0 ;; esac
    case "$t" in "$v"*) return 0 ;; esac
    return 1
}

# --- check assets and in-package layout per arch ----------------------------

for arch in amd64 arm64; do
    want="daedalus-agent_${VERSION}_linux_${arch}.tar.gz"
    hit=""
    near_miss=""

    # Candidates: daedalus-agent_*_linux_<arch>.tar.gz; extract each version token and compare.
    for candidate in "${DIST}"/daedalus-agent_*_linux_"${arch}".tar.gz; do
        [ -f "$candidate" ] || continue
        base="$(basename "$candidate")"
        token="${base#daedalus-agent_}"
        token="${token%_linux_${arch}.tar.gz}"
        if token_matches "$token" "$VERSION"; then
            hit="$base"
            break
        fi
        near_miss="${near_miss} ${base}"
    done

    if [ -z "$hit" ]; then
        if [ -n "$near_miss" ]; then
            report "缺资产 ${arch}: 期望 ${want};dist 里只有:${near_miss}(版本不匹配,不计入)"
        else
            report "缺资产 ${arch}: 期望 ${want}(dist 里没有)"
        fi
        continue
    fi

    # In-package layout: must contain both bin/daedalus-agent and scripts/install.sh.
    listing="$(tar -tzf "${DIST}/${hit}" 2>/dev/null)"
    if ! printf '%s\n' "$listing" | grep -Eq '(^|/)bin/daedalus-agent$'; then
        report "包内缺 bin/daedalus-agent: ${hit}"
    fi
    if ! printf '%s\n' "$listing" | grep -Eq '(^|/)scripts/install\.sh$'; then
        report "包内缺 scripts/install.sh: ${hit}"
    fi
done

# --- checksum file ----------------------------------------------------------

if [ ! -f "${DIST}/SHA256SUMS" ]; then
    report "缺 SHA256SUMS: ${DIST}/SHA256SUMS"
fi

if [ "$missing" -ne 0 ]; then
    echo "check-release-assets: FAIL (${VERSION})"
    exit 1
fi

echo "check-release-assets: OK (${VERSION})"
exit 0
