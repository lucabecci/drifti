#!/usr/bin/env sh
# Copyright 2026 Luca Becci
# SPDX-License-Identifier: MIT OR Apache-2.0
# Local credential-free demo script for `drifti run`.
set -eu

target="${1:-drifti-demo-note.txt}"
printf 'Hello from Drifti local demo\n' > "$target"
printf 'Wrote %s\n' "$target"
