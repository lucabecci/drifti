# Copyright 2026 Luca Becci
# SPDX-License-Identifier: MIT OR Apache-2.0
# Local credential-free demo script for `drifti run` on Windows.
param(
    [string]$Target = "drifti-demo-note.txt"
)
$ErrorActionPreference = 'Stop'
Set-Content -LiteralPath $Target -Value 'Hello from Drifti local demo' -Encoding utf8NoBOM
Write-Host "Wrote $Target"
