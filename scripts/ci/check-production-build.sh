#!/bin/bash
# Guard: production artifacts must not contain any dev/test environment override.
#
# Every knob the E2E suite relies on is compiled behind a Cargo feature
# (dev-state-override, dev-udp-loopback, dev-polkit-bypass, dev-socket-override,
# fallback-socket) AND requires TAPAUTH_DEV_MODE at runtime. The first layer is
# the one that is easy to lose: Cargo unifies features per package across a
# workspace build, so `cargo build --workspace --features tapauthd/fallback-socket`
# compiles shared/dev-state-override into the GUI and PAM module as well, even
# though neither crate asks for it. `packaging/tapauth.spec` builds
# `cargo build --workspace --release`, so a stray --features there would ship
# environment-controlled state/socket redirection in pam_tapauth.so.
#
# This script builds the shipped artifacts the way the installers do, then fails
# if a dev-only variable name survives into them. It also verifies the check
# itself can fire (positive control), so a broken `strings` cannot make it pass
# vacuously.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
cd "$PROJECT_ROOT"

export CARGO_TARGET_DIR="${PROJECT_ROOT}/target"

STRINGS_BIN="${STRINGS_BIN:-strings}"
if ! command -v "$STRINGS_BIN" >/dev/null 2>&1; then
    echo "❌ ERROR: '$STRINGS_BIN' not found. Install binutils (provides strings)."
    exit 1
fi

# Variable names / feature tags that must never appear in a shipped binary. All
# of these are read only behind dev Cargo features (dev-state-override,
# dev-udp-loopback, dev-socket-override, dev-polkit-bypass, dev-firewall-bypass,
# fallback-socket), so a clean scan proves no dev knob was compiled into the
# artifact. TAPAUTH_DEV_MODE matters in particular because it is the ONLY
# runtime string of dev-polkit-bypass: without it, an accidental
# dev-polkit-bypass build would pass the scan. dev-firewall-bypass has no env
# var at all, so its cfg'd warning literal carries the tag that is scanned for.
DEV_VARS_CLIENT=("TAPAUTHD_SOCK" "TAPAUTH_STATE_DIR" "TAPAUTH_DEV_UDP_TARGET" "TAPAUTH_DEV_MODE")
DEV_VARS_DAEMON=("TAPAUTHD_SOCK" "TAPAUTH_STATE_DIR" "TAPAUTH_DEV_UDP_TARGET" "TAPAUTH_DEV_MODE" "dev-firewall-bypass")
FORBIDDEN_FEATURES=(
    "dev-state-override"
    "dev-udp-loopback"
    "dev-polkit-bypass"
    "dev-firewall-bypass"
    "dev-socket-override"
    "fallback-socket"
    "fuzz-api"
)

echo "==> Checking resolved Cargo feature graphs (default features)"
for crate in shared tapauthd client-pam client-config-gui; do
    tree_out=$(cargo tree -e features -p "$crate")
    for feat in "${FORBIDDEN_FEATURES[@]}"; do
        if grep -qF "feature \"${feat}\"" <<<"$tree_out"; then
            echo "❌ ERROR: crate '$crate' enables forbidden dev/test feature '$feat' in default build"
            exit 1
        fi
    done
    echo "✅ $crate: no dev/test features in resolved feature graph"
done

echo "==> Building production artifacts (per crate, default features, debug & release)"
# Mirrors install.sh: each crate is built on its own so no dev feature can be
# pulled in through workspace feature unification.
cargo build --quiet -p tapauthd
cargo build --quiet -p client-pam
cargo build --quiet -p client-config-gui

cargo build --quiet --release -p tapauthd
cargo build --quiet --release -p client-pam
cargo build --quiet --release -p client-config-gui

fail=0

check_artifact() {
    local artifact=$1
    shift
    local vars=("$@")
    if [ ! -f "$artifact" ]; then
        echo "❌ ERROR: expected artifact '$artifact' was not built"
        fail=1
        return
    fi
    local hits=0
    local var
    for var in "${vars[@]}"; do
        local n
        n=$("$STRINGS_BIN" "$artifact" | grep -c "$var" || true)
        if [ "$n" != "0" ]; then
            echo "❌ ERROR: $artifact contains dev override '$var' ($n match(es))"
            hits=1
        fi
    done
    if [ "$hits" = "0" ]; then
        echo "✅ $artifact: no dev environment overrides compiled in"
    else
        fail=1
    fi
}

echo "==> Checking debug artifacts"
check_artifact "${CARGO_TARGET_DIR}/debug/tapauthd" "${DEV_VARS_DAEMON[@]}"
# tapauth-ipc-cli is a testing-only admin tool, deliberately NOT shipped by the
# distro packages; it is built here anyway and scanned so no dev override can
# leak into a workspace/test binary either.
check_artifact "${CARGO_TARGET_DIR}/debug/tapauth-ipc-cli" "${DEV_VARS_CLIENT[@]}"
check_artifact "${CARGO_TARGET_DIR}/debug/libclient_pam.so" "${DEV_VARS_CLIENT[@]}"
check_artifact "${CARGO_TARGET_DIR}/debug/tapauth-config" "${DEV_VARS_CLIENT[@]}"

echo "==> Checking release artifacts (shipping binaries + the test-only IPC CLI)"
check_artifact "${CARGO_TARGET_DIR}/release/tapauthd" "${DEV_VARS_DAEMON[@]}"
check_artifact "${CARGO_TARGET_DIR}/release/tapauth-ipc-cli" "${DEV_VARS_CLIENT[@]}"
check_artifact "${CARGO_TARGET_DIR}/release/libclient_pam.so" "${DEV_VARS_CLIENT[@]}"
check_artifact "${CARGO_TARGET_DIR}/release/tapauth-config" "${DEV_VARS_CLIENT[@]}"

# Positive control: prove the scan above is capable of detecting a dev build.
# Without this, a missing/garbled strings binary would report "clean" for every
# artifact and the guard would pass vacuously.
#
# EVERY tag either scanner looks for is checked here, not a sample of two. A
# `strings` that stopped matching one tag would report "0 matches" for it in
# every artifact, and the check would still pass while proving nothing about
# that tag — so one tag left uncontrolled is one dev override the guard cannot
# actually detect. DEV_VARS_DAEMON is a superset of DEV_VARS_CLIENT (it only
# adds dev-firewall-bypass), and `--features fallback-socket` folds in all five
# daemon dev knobs, so this one build carries every tag both lists name.
# (Note: count matches with `grep -c` rather than `grep -q` — under `pipefail` an
# early-exit `grep -q` closes the pipe and makes `strings` fail with SIGPIPE,
# which turns a successful match into a false negative.)
echo "==> Positive control: rebuilding tapauthd with fallback-socket (dev build)"
cargo build --quiet -p tapauthd --features fallback-socket
control_seen=""
control_missing=""
for tag in "${DEV_VARS_DAEMON[@]}"; do
    n=$("$STRINGS_BIN" "${CARGO_TARGET_DIR}/debug/tapauthd" | grep -c "$tag" || true)
    n=${n:-0}
    control_seen="${control_seen}${tag} (${n}) "
    if [ "$n" = "0" ]; then
        control_missing="${control_missing}${tag} "
    fi
done
if [ -z "$control_missing" ]; then
    echo "✅ dev build contains every scanned tag: ${control_seen}— the scan can detect overrides"
else
    echo "❌ ERROR: the dev reference build is missing scanned tag(s): ${control_missing}"
    echo "   (${control_seen})"
    echo "   The string scan is not working (check \$STRINGS_BIN) for the tag(s) above;"
    echo "   the checks above are meaningless until this positive control passes."
    fail=1
fi

# Restore the production artifact so a later step cannot pick up the dev build.
cargo build --quiet -p tapauthd

if [ "$fail" != "0" ]; then
    echo ""
    echo "❌ Production-build check FAILED."
    echo "   Production builds must not enable dev-state-override / dev-udp-loopback /"
    echo "   dev-polkit-bypass / dev-firewall-bypass / fallback-socket / dev-socket-override"
    echo "   (see AGENTS.md)."
    exit 1
fi

echo ""
echo "🎉 Production-build check passed."
