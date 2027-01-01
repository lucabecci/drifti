#!/usr/bin/env bash
# Copyright 2026 Luca Becci
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Isolated local feasibility probe runner for macOS Endpoint Security.
# Compiles the probe in a temporary directory, inspects ad-hoc signing
# metadata, and executes the probe against a controlled child fixture.

set -euo pipefail

if [[ "$(uname -s)" != "Darwin" ]]; then
  echo "error: this feasibility probe only runs on macOS (Darwin)." >&2
  exit 2
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROBE_SRC="${SCRIPT_DIR}/es-feasibility-probe.c"
INSPECT_SCRIPT="${SCRIPT_DIR}/inspect-signing-metadata.sh"

TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/drifti-macos-es-probe.XXXXXX")"
trap 'rm -rf -- "$TMP_DIR"' EXIT

PROBE_BIN="${TMP_DIR}/es-feasibility-probe"
FIXTURE_DIR="${TMP_DIR}/fixture"
mkdir -p "$FIXTURE_DIR"

echo "=== Host Metadata ==="
echo "os: $(sw_vers -productName) $(sw_vers -productVersion) ($(sw_vers -buildVersion))"
echo "arch: $(uname -m)"
echo "uid: $(id -u)"
echo "sip: $(csrutil status 2>&1 || echo 'unavailable')"

echo
echo "=== Compile Isolated ES Probe ==="
cc -Wall -Wextra -Werror -O2 "$PROBE_SRC" -lEndpointSecurity -lbsm -o "$PROBE_BIN"
echo "compiled: ok"

echo
echo "=== Signing & Entitlements Inspection ==="
if [[ -x "$INSPECT_SCRIPT" ]]; then
  "$INSPECT_SCRIPT" "$PROBE_BIN" | grep -E "^(===|Format=|Signature=|TeamIdentifier=|Authority=|\(no entitlements|.*endpoint-security|.*rejected|.*accepted)" || true
else
  codesign -dv "$PROBE_BIN" 2>&1 || true
fi

echo
echo "=== Endpoint Security Probe Execution ==="
set +e
"$PROBE_BIN" /bin/sh -c 'printf "hello" > "$1/created.txt" && cat "$1/created.txt" >/dev/null && rm -f "$1/created.txt"' _ "$FIXTURE_DIR"
PROBE_EXIT=$?
set -e
echo "probe_exit_code: ${PROBE_EXIT}"
if [[ "$PROBE_EXIT" -ne 0 ]]; then
  echo "status: blocked (missing Apple Endpoint Security entitlement, root privilege, or Full Disk Access)"
fi
