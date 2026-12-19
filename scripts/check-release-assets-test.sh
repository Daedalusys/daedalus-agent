#!/usr/bin/env bash
# check-release-assets-test.sh -- table-driven self-test for check-release-assets.sh.
#
# Why self-test: the release asset gate is the last line of defense for "no bad
# package reaches the release", yet CI unit tests do not cover the gate itself
# (it runs after packaging). This self-test builds synthetic dist directories
# with mktemp -d (tar -czf packages with bin/ and scripts/) and runs the subject
# on each case, asserting **exit code** and **message text** (the message must
# name the missing item, or operators seeing "assets incomplete" still would
# not know what to check).
#
# Cases 1-4 are the main paths (complete / missing arch / missing checksum /
# missing in-package installer); cases 5-6 pin the matching rule: an exact
# version must never be impersonated by a snapshot package (false green), while
# a snapshot-shaped version must match by prefix -- neither tier may drift.
#
# No side effects: only reads the subject script in the repo; artifacts stay in
# temporary directories and the repo's dist/ is never touched.
#
# Usage: bash scripts/check-release-assets-test.sh
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SUBJECT="${SCRIPT_DIR}/check-release-assets.sh"

# Version for the self-test: must have no leading v (same shape as goreleaser's
# {{ .Version }}); deliberately a version absent from the repo so it cannot hit
# real artifacts.
VERSION="9.9.9"

fail_n=0
pass_n=0

# When the subject script does not exist yet: this is the normal red state, so
# report failure immediately (one entry, not six noisy per-case failures).
if [ ! -f "$SUBJECT" ]; then
    echo "被测脚本不存在: ${SUBJECT}"
    echo "RESULT: SELFTEST FAIL (1)"
    exit 1
fi

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

# --- build synthetic artifacts ----------------------------------------------

# stage_pkg <stage-root> <with install.sh: 0|1>
# Create an in-package layout: <pkg>/bin/daedalus-agent (+ <pkg>/scripts/install.sh).
stage_pkg() {
    local root="$1" with_install="$2"
    mkdir -p "$root/pkg/bin"
    printf 'fake binary\n' >"$root/pkg/bin/daedalus-agent"
    chmod +x "$root/pkg/bin/daedalus-agent"
    if [ "$with_install" = "1" ]; then
        mkdir -p "$root/pkg/scripts"
        printf '#!/usr/bin/env bash\n# fake installer\n' >"$root/pkg/scripts/install.sh"
        chmod +x "$root/pkg/scripts/install.sh"
    fi
}

# make_tarball <distdir> <token> <arch> <with install.sh: 0|1>
# Create daedalus-agent_<token>_linux_<arch>.tar.gz; token may deliberately differ
# from VERSION to simulate snapshot version shapes (without hardcoding goreleaser's
# concrete shape in the test).
make_tarball() {
    local dist="$1" token="$2" arch="$3" with_install="$4" stage
    stage="$(mktemp -d)"
    stage_pkg "$stage" "$with_install"
    tar -czf "${dist}/daedalus-agent_${token}_linux_${arch}.tar.gz" -C "$stage" pkg
    rm -rf "$stage"
}

# make_sums <distdir> -- create a SHA256SUMS (contents need not be real; the gate only checks presence).
make_sums() {
    local dist="$1"
    printf '%s  %s\n' "0000000000000000000000000000000000000000000000000000000000000000" \
        "daedalus-agent_${VERSION}_linux_amd64.tar.gz" >"${dist}/SHA256SUMS"
}

# new_dist -- create an empty synthetic dist directory.
new_dist() {
    local d
    d="$(mktemp -d -p "$TMP")"
    printf '%s' "$d"
}

# --- assertions -------------------------------------------------------------

# run_subject <distdir> [version] -> set globals out (merged stdout/stderr) and rc (exit code).
run_subject() {
    local dist="$1" version="${2:-$VERSION}"
    out="$(bash "$SUBJECT" "$dist" "$version" 2>&1)"
    rc=$?
}

# expect <name> <expected exit code> <expected keyword>
expect() {
    local name="$1" want_rc="$2" want_kw="$3"
    if [ "$rc" != "$want_rc" ]; then
        printf '  FAIL  %s (期望退出码 %s,实际 %s)\n--- 被测输出 ---\n%s\n---\n' \
            "$name" "$want_rc" "$rc" "$out"
        fail_n=$((fail_n + 1))
        return
    fi
    if [ -n "$want_kw" ] && ! printf '%s' "$out" | grep -qF -- "$want_kw"; then
        printf '  FAIL  %s (输出不含关键字 %s)\n--- 被测输出 ---\n%s\n---\n' \
            "$name" "$want_kw" "$out"
        fail_n=$((fail_n + 1))
        return
    fi
    printf '  PASS  %s\n' "$name"
    pass_n=$((pass_n + 1))
}

echo "== check-release-assets-test.sh =="

# Case 1: all three present and in-package layout correct -> exit 0.
d="$(new_dist)"
make_tarball "$d" "$VERSION" amd64 1
make_tarball "$d" "$VERSION" arm64 1
make_sums "$d"
run_subject "$d"
expect "三件齐全、包内布局正确 → exit 0" 0 "check-release-assets: OK"

# Case 2: missing arm64 package -> exit 1, output names arm64.
d="$(new_dist)"
make_tarball "$d" "$VERSION" amd64 1
make_sums "$d"
run_subject "$d"
expect "缺 arm64 包 → exit 1 且点名 arm64" 1 "arm64"

# Case 3: missing SHA256SUMS -> exit 1, output names SHA256SUMS.
d="$(new_dist)"
make_tarball "$d" "$VERSION" amd64 1
make_tarball "$d" "$VERSION" arm64 1
run_subject "$d"
expect "缺 SHA256SUMS → exit 1 且点名 SHA256SUMS" 1 "SHA256SUMS"

# Case 4: tarball lacks scripts/install.sh -> exit 1, output names install.sh.
d="$(new_dist)"
make_tarball "$d" "$VERSION" amd64 0
make_tarball "$d" "$VERSION" arm64 0
make_sums "$d"
run_subject "$d"
expect "包内缺 scripts/install.sh → exit 1 且点名 install.sh" 1 "install.sh"

# Case 5 (false-green guard): pass exact version 9.9.9 while dist holds only
# SNAPSHOT-suffixed packages -> must exit 1. Otherwise a snapshot package could
# impersonate a real release and an unpinned artifact could be uploaded.
d="$(new_dist)"
make_tarball "$d" "${VERSION}-SNAPSHOT-fake123" amd64 1
make_tarball "$d" "${VERSION}-SNAPSHOT-fake123" arm64 1
make_sums "$d"
run_subject "$d"
expect "精确版本不得被 SNAPSHOT 包冒充 → exit 1 且点名 amd64" 1 "amd64"

# Case 6 (snapshot tolerance): pass a snapshot-suffixed version while assets
# use another snapshot shape -> prefix match, exit 0 (do not hardcode
# goreleaser's concrete shape in script or tests).
d="$(new_dist)"
make_tarball "$d" "${VERSION}-SNAPSHOT-fake123" amd64 1
make_tarball "$d" "${VERSION}-SNAPSHOT-fake123" arm64 1
make_sums "$d"
run_subject "$d" "${VERSION}-snapshot"
expect "snapshot 形态按前缀命中 → exit 0" 0 "check-release-assets: OK"

if [ "$fail_n" -eq 0 ]; then
    echo "RESULT: SELFTEST PASS (${pass_n})"
    exit 0
fi
echo "RESULT: SELFTEST FAIL (${fail_n})"
exit 1
