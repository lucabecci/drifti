# Copyright 2026 Luca Becci
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Isolated local feasibility probe runner for Windows ETW.
# Compiles the Win32 ETW probe in a temporary directory, records host and
# session-privilege metadata, and runs the probe against a controlled child
# fixture without modifying system state or default Drifti backend selection.

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

if ($env:OS -ne "Windows_NT") {
    Write-Error "This feasibility probe only runs on Windows."
    exit 2
}

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$ProbeSrc = Join-Path $ScriptDir "etw-feasibility-probe.c"
$TempRoot = Join-Path ([System.IO.Path]::GetTempPath()) ("drifti-win-etw-probe-" + [Guid]::NewGuid().ToString("N"))
$FixtureDir = Join-Path $TempRoot "fixture"
$ProbeBin = Join-Path $TempRoot "etw-feasibility-probe.exe"
$ProbeObj = Join-Path $TempRoot "etw-feasibility-probe.obj"
$CmdExe = Join-Path $env:SystemRoot "System32\cmd.exe"

New-Item -ItemType Directory -Path $FixtureDir -Force | Out-Null
$PushedLocation = $false

try {
    $Identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $Principal = New-Object Security.Principal.WindowsPrincipal($Identity)
    $IsAdmin = $Principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    $InPerfLogUsers = $Principal.IsInRole("BUILTIN\Performance Log Users")

    Write-Output "=== Host Metadata ==="
    Write-Output ("os: " + [System.Environment]::OSVersion.VersionString)
    Write-Output ("arch: " + $env:PROCESSOR_ARCHITECTURE)
    Write-Output ("is_administrator: " + $IsAdmin.ToString().ToLowerInvariant())
    Write-Output ("in_performance_log_users: " + $InPerfLogUsers.ToString().ToLowerInvariant())

    Write-Output ""
    Write-Output "=== Compile Isolated ETW Probe ==="
    $ClCmd = Get-Command cl.exe -ErrorAction SilentlyContinue
    if ($null -eq $ClCmd) {
        Write-Error "cl.exe (Visual Studio C++ Build Tools) not found on PATH. Run from a Developer PowerShell prompt."
        exit 3
    }

    & $ClCmd.Source /nologo /W4 /WX /O2 "/Fe:$ProbeBin" "/Fo:$ProbeObj" $ProbeSrc advapi32.lib
    if ($LASTEXITCODE -ne 0) {
        Write-Error "Failed to compile etw-feasibility-probe.c (exit $LASTEXITCODE)."
        exit $LASTEXITCODE
    }
    Write-Output "compiled: ok"

    Write-Output ""
    Write-Output "=== ETW Probe Execution ==="
    Push-Location -LiteralPath $FixtureDir
    $PushedLocation = $true

    # No nested quotes and no %TEMP% expansion: runs strictly in $FixtureDir via absolute System32\cmd.exe.
    $FixtureArgs = '/D /C echo hello>created.txt && type created.txt >nul && del /Q created.txt'
    & $ProbeBin $CmdExe $FixtureArgs
    $ProbeExit = $LASTEXITCODE

    Write-Output ("probe_exit_code: " + $ProbeExit)
    if ($ProbeExit -ne 0) {
        Write-Output "status: blocked (insufficient ETW session rights or provider access)"
    }
}
finally {
    if ($PushedLocation) {
        Pop-Location
    }
    Remove-Item -LiteralPath $TempRoot -Recurse -Force -ErrorAction SilentlyContinue
}
