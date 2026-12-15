<#
.SYNOPSIS
    OpenClaw / MoltBot / ClawdBot Security Detector
    Author: Joe Shenouda (shenouda.nl)
.DESCRIPTION
    Scans the local Windows machine (and optionally a remote host) for signs of an
    exposed OpenClaw / MoltBot / ClawdBot agent: TCP port 18789, running processes,
    config folders, persistence entries, firewall allow rules, Docker/WSL port
    forwarding, then prints a verdict or a machine-readable JSON report.
.PARAMETER Json
    Print a single JSON report to stdout instead of the interactive output.
.PARAMETER Quiet
    Print only one verdict line (or only the JSON when combined with -Json).
.PARAMETER Fix
    Apply safe remediation: add an inbound firewall block rule for TCP 18789 when
    the port is listening, and stop processes named openclaw / moltbot / clawdbot.
    Use -WhatIf to preview.
.PARAMETER NoPause
    Do not wait for Enter at the end (for automation, scheduled tasks, CI).
.PARAMETER ComputerName
    Also test whether TCP 18789 on this host name or IP accepts connections.
.EXAMPLE
    .\Check-OpenClaw.ps1
.EXAMPLE
    .\Check-OpenClaw.ps1 -Json -NoPause
.EXAMPLE
    .\Check-OpenClaw.ps1 -Fix -WhatIf
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [switch]$Json,
    [switch]$Quiet,
    [switch]$Fix,
    [switch]$NoPause,
    [string]$ComputerName
)

$scriptVersion = '1.1'
$targetNames = @('openclaw', 'moltbot', 'clawdbot')

# --- 1. HELPER FUNCTIONS & VISUALS ---

function Test-MentionsTarget {
    param([string]$Text)
    if ([string]::IsNullOrWhiteSpace($Text)) { return $false }
    $lower = $Text.ToLower()
    foreach ($t in $targetNames) { if ($lower.Contains($t)) { return $true } }
    return $false
}

function Write-Typewriter {
    param([string]$Message, [ConsoleColor]$Color = 'White', [int]$Speed = 4)
    if ($Quiet -or $Json) { return }
    foreach ($ch in $Message.ToCharArray()) {
        Write-Host $ch -NoNewline -ForegroundColor $Color
        if ($Speed -gt 0) { Start-Sleep -Milliseconds $Speed }
    }
    Write-Host ''
}

function Write-Banner {
    if ($Quiet -or $Json) { return }
    try { Clear-Host } catch { $null = $_ }
    $cyan = 'Cyan'
    Write-Host '================================================================' -ForegroundColor DarkGray
    Write-Host '   ___                   _____ _                 ' -ForegroundColor $cyan
    Write-Host '  / _ \ _ __   ___ _ __ /  __ \ | __ ___      __ ' -ForegroundColor $cyan
    Write-Host " | | | | '_ \ / _ \ '_ \| /  \/ |/ _ \ \ /\ / / " -ForegroundColor $cyan
    Write-Host ' | |_| | |_) |  __/ | | | \__/\ | (_| |\ V  V /  ' -ForegroundColor $cyan
    Write-Host '  \___/| .__/ \___|_| |_|\____/_|\__,_| \_/\_/   ' -ForegroundColor $cyan
    Write-Host ('       | |   SECURITY SCANNER v' + $scriptVersion + '               ') -ForegroundColor $cyan
    Write-Host '       |_|   ' -ForegroundColor $cyan -NoNewline
    Write-Host 'By Joe Shenouda (shenouda.nl)' -ForegroundColor Yellow
    Write-Host '================================================================' -ForegroundColor DarkGray
    Write-Host ''
}

function Write-Step {
    param([string]$Message)
    if ($Quiet -or $Json) { return }
    Write-Host (' [ ] ' + $Message + ' ... ') -NoNewline -ForegroundColor Cyan
    Write-Host 'OK' -ForegroundColor Green
}

# --- 2. CORE DETECTION FUNCTIONS ---

function Test-OpenClawPort {
    param([int]$Port = 18789)
    $result = [ordered]@{ check = 'port'; port = $Port; listening = $false; exposed = $false; localAddress = $null; pid = @() }
    try {
        $conns = @(Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue)
        if ($conns.Count -gt 0) {
            $result.listening = $true
            $addresses = @($conns | Select-Object -ExpandProperty LocalAddress -Unique)
            $result.localAddress = ($addresses -join ', ')
            $result.exposed = [bool](@($addresses | Where-Object { $_ -eq '0.0.0.0' -or $_ -eq '::' }).Count -gt 0)
            $result.pid = @($conns | Select-Object -ExpandProperty OwningProcess -Unique)
        }
    } catch { $null = $_ }
    return $result
}

function Get-OpenClawProcess {
    $found = @()
    foreach ($proc in @(Get-Process -ErrorAction SilentlyContinue)) {
        $pName = $proc.ProcessName.ToLower()
        $pPath = ''
        try { $pPath = [string]$proc.Path } catch { $pPath = '' }
        $match = $false
        if ($targetNames -contains $pName) { $match = $true }
        elseif ($pName -eq 'node' -and (Test-MentionsTarget $pPath)) { $match = $true }
        if ($match) { $found += [ordered]@{ pid = $proc.Id; name = $proc.ProcessName; path = $pPath } }
    }
    return $found
}

function Get-OpenClawConfigFolder {
    $userProfile = $env:USERPROFILE
    $pathsToCheck = @(
        (Join-Path $userProfile '.openclaw'), (Join-Path $userProfile '.moltbot'),
        (Join-Path $userProfile '.clawdbot'), (Join-Path $userProfile 'clawdbot'), (Join-Path $userProfile 'moltbot')
    )
    $found = @()
    foreach ($path in $pathsToCheck) {
        if (Test-Path -LiteralPath $path) { $found += $path }
    }
    return $found
}

function Get-OpenClawPersistence {
    $out = [ordered]@{ scheduledTasks = @(); runKeys = @() }
    try {
        foreach ($task in @(Get-ScheduledTask -ErrorAction SilentlyContinue)) {
            $joined = (@($task.Actions | ForEach-Object { [string]$_.Execute + ' ' + [string]$_.Arguments }) -join ' ')
            if (Test-MentionsTarget $joined) { $out.scheduledTasks += [string]$task.TaskName }
        }
    } catch { $null = $_ }
    $runKeyPaths = @(
        'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run',
        'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run',
        'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run'
    )
    foreach ($rk in $runKeyPaths) {
        if (-not (Test-Path $rk)) { continue }
        try {
            $props = Get-ItemProperty -Path $rk -ErrorAction Stop
            foreach ($p in $props.PSObject.Properties) {
                if ($p.Name -like 'PS*') { continue }
                if (Test-MentionsTarget ([string]$p.Name + ' ' + [string]$p.Value)) { $out.runKeys += ($rk + ' :: ' + $p.Name) }
            }
        } catch { $null = $_ }
    }
    return $out
}

function Get-OpenClawFirewallRule {
    $rules = @()
    try {
        $filters = @(Get-NetFirewallPortFilter -Protocol TCP -ErrorAction SilentlyContinue | Where-Object { @($_.LocalPort) -contains '18789' -or [string]$_.LocalPort -eq '18789' })
        foreach ($pf in $filters) {
            $rule = Get-NetFirewallRule -Name $pf.InstanceID -ErrorAction SilentlyContinue
            if ($rule -and [string]$rule.Enabled -eq 'True' -and [string]$rule.Direction -eq 'Inbound' -and [string]$rule.Action -eq 'Allow') {
                $rules += [ordered]@{ name = [string]$rule.DisplayName; profile = [string]$rule.Profile }
            }
        }
    } catch { $null = $_ }
    return $rules
}

function Get-OpenClawPortProxy {
    $found = @()
    try {
        foreach ($line in @(netsh interface portproxy show v4tov4 2>$null)) {
            if ([string]$line -match '18789') { $found += ([string]$line).Trim() }
        }
    } catch { $null = $_ }
    return $found
}

function Get-OpenClawDockerContainer {
    $result = [ordered]@{ available = $false; containers = @(); portMappings = @() }
    if (-not (Get-Command docker -ErrorAction SilentlyContinue)) { return $result }
    $result.available = $true
    try {
        foreach ($line in @(docker ps --format '{{.Names}}|{{.Image}}|{{.Ports}}' 2>$null)) {
            if (-not $line) { continue }
            $parts = ([string]$line) -split '\|', 3
            $name = [string]$parts[0]
            $image = if ($parts.Count -gt 1) { [string]$parts[1] } else { '' }
            $ports = if ($parts.Count -gt 2) { [string]$parts[2] } else { '' }
            if ((Test-MentionsTarget $name) -or (Test-MentionsTarget $image)) { $result.containers += ($name + ' (' + $image + ')') }
            if ($ports -match '18789') { $result.portMappings += ($name + ' ' + $ports) }
        }
    } catch { $null = $_ }
    return $result
}

function Test-OpenClawRemotePort {
    param([string]$Name, [int]$Port = 18789, [int]$TimeoutMs = 3000)
    $result = [ordered]@{ target = $Name; port = $Port; reachable = $false; error = $null }
    $client = $null
    try {
        $client = New-Object System.Net.Sockets.TcpClient
        $iar = $client.BeginConnect($Name, $Port, $null, $null)
        if ($iar.AsyncWaitHandle.WaitOne($TimeoutMs, $false)) {
            $client.EndConnect($iar)
            $result.reachable = $true
        } else {
            $result.error = 'timeout'
        }
    } catch {
        $result.error = $_.Exception.Message
    } finally {
        if ($client) { $client.Close() }
    }
    return $result
}

# --- 3. MAIN EXECUTION FLOW ---

Write-Banner
Write-Typewriter 'INITIALIZING SECURITY PROTOCOLS...' -Color Gray

Write-Step 'Scanning Network Interfaces'
$portResult = Test-OpenClawPort -Port 18789

Write-Step 'Analyzing Running Processes'
$procResult = @(Get-OpenClawProcess)

Write-Step 'Forensic File Scan (User Profile)'
$fileResult = @(Get-OpenClawConfigFolder)

Write-Step 'Checking Startup Tasks and Run Keys'
$persistResult = Get-OpenClawPersistence

Write-Step 'Checking Firewall Rules and Port Forwarding'
$firewallResult = @(Get-OpenClawFirewallRule)
$portProxyResult = @(Get-OpenClawPortProxy)

Write-Step 'Checking Docker Containers'
$dockerResult = Get-OpenClawDockerContainer

$remoteResult = $null
if ($ComputerName) {
    Write-Step ('Testing TCP 18789 on ' + $ComputerName)
    $remoteResult = Test-OpenClawRemotePort -Name $ComputerName -Port 18789
}

# --- 4. CONSOLE OUTPUT (interactive) ---

if (-not $Quiet -and -not $Json) {
    if ($portResult.listening) {
        if ($portResult.exposed) {
            Write-Host ('   [!!!] CRITICAL: Port 18789 is OPEN (' + $portResult.localAddress + ') -> PUBLICLY EXPOSED!') -ForegroundColor Red
        } else {
            Write-Host ('   [!] WARNING: Port 18789 is OPEN (Bound to ' + $portResult.localAddress + ')') -ForegroundColor Yellow
        }
    } else {
        Write-Host '   [+] Port 18789 is secure (Not listening).' -ForegroundColor Green
    }

    if ($procResult.Count -gt 0) {
        Write-Host '   [!] ACTIVE AGENTS DETECTED:' -ForegroundColor Red
        foreach ($p in $procResult) { Write-Host ('       -> PID: ' + $p.pid + ' | Name: ' + $p.name) -ForegroundColor Magenta }
    } else {
        Write-Host '   [+] No active malicious agents found in memory.' -ForegroundColor Green
    }

    if ($fileResult.Count -gt 0) {
        Write-Host '   [!] CONFIGURATION ARTIFACTS FOUND:' -ForegroundColor Yellow
        foreach ($f in $fileResult) { Write-Host ('       -> ' + $f) -ForegroundColor DarkYellow }
    } else {
        Write-Host '   [+] No configuration folders found.' -ForegroundColor Green
    }

    if (@($persistResult.scheduledTasks).Count -gt 0 -or @($persistResult.runKeys).Count -gt 0) {
        Write-Host '   [!] PERSISTENCE ENTRIES FOUND:' -ForegroundColor Yellow
        foreach ($t in @($persistResult.scheduledTasks)) { Write-Host ('       -> Scheduled task: ' + $t) -ForegroundColor DarkYellow }
        foreach ($k in @($persistResult.runKeys)) { Write-Host ('       -> Run key: ' + $k) -ForegroundColor DarkYellow }
    } else {
        Write-Host '   [+] No scheduled tasks or Run keys reference the agent.' -ForegroundColor Green
    }

    if ($firewallResult.Count -gt 0 -or $portProxyResult.Count -gt 0) {
        Write-Host '   [!] INBOUND RULES FOR PORT 18789 FOUND:' -ForegroundColor Yellow
        foreach ($fw in $firewallResult) { Write-Host ('       -> Firewall rule: ' + $fw.name + ' (' + $fw.profile + ')') -ForegroundColor DarkYellow }
        foreach ($px in $portProxyResult) { Write-Host ('       -> Port proxy: ' + $px) -ForegroundColor DarkYellow }
    } else {
        Write-Host '   [+] No firewall allow rule or port proxy exposes 18789.' -ForegroundColor Green
    }

    if ($dockerResult.available) {
        if (@($dockerResult.containers).Count -gt 0 -or @($dockerResult.portMappings).Count -gt 0) {
            Write-Host '   [!] DOCKER CONTAINERS OF INTEREST:' -ForegroundColor Yellow
            foreach ($c in @($dockerResult.containers)) { Write-Host ('       -> ' + $c) -ForegroundColor DarkYellow }
            foreach ($m in @($dockerResult.portMappings)) { Write-Host ('       -> Published port: ' + $m) -ForegroundColor DarkYellow }
        } else {
            Write-Host '   [+] No running Docker container publishes or matches port 18789.' -ForegroundColor Green
        }
    } elseif (-not $Quiet) {
        Write-Host '   [i] Docker is not installed - container check skipped.' -ForegroundColor DarkGray
    }

    if ($remoteResult) {
        if ($remoteResult.reachable) {
            Write-Host ('   [!!!] CRITICAL: ' + $ComputerName + ':18789 accepts TCP connections -> EXPOSED!') -ForegroundColor Red
        } else {
            Write-Host ('   [+] ' + $ComputerName + ':18789 did not accept a connection (' + $remoteResult.error + ').') -ForegroundColor Green
        }
    }
    Write-Host ''
}

# --- 5. VERDICT ---

$isExposed = [bool]($portResult.listening -or $procResult.Count -gt 0 -or ($remoteResult -and $remoteResult.reachable) -or @($dockerResult.portMappings).Count -gt 0)
$hasWarnings = [bool]($fileResult.Count -gt 0 -or @($persistResult.scheduledTasks).Count -gt 0 -or @($persistResult.runKeys).Count -gt 0 -or $firewallResult.Count -gt 0 -or $portProxyResult.Count -gt 0 -or @($dockerResult.containers).Count -gt 0)
$verdict = if ($isExposed) { 'exposed' } elseif ($hasWarnings) { 'warning' } else { 'clean' }
$exitCode = if ($isExposed) { 2 } elseif ($hasWarnings) { 1 } else { 0 }

# --- 6. OPTIONAL SAFE REMEDIATION (-Fix) ---

$fixes = @()
if ($Fix) {
    if ($portResult.listening) {
        $ruleName = 'Block OpenClaw port 18789 inbound'
        if ($PSCmdlet.ShouldProcess($ruleName, 'Add a Windows Firewall inbound block rule for TCP 18789')) {
            try {
                $existing = Get-NetFirewallRule -DisplayName $ruleName -ErrorAction SilentlyContinue
                if (-not $existing) {
                    New-NetFirewallRule -DisplayName $ruleName -Direction Inbound -Protocol TCP -LocalPort 18789 -Action Block -Profile Any -ErrorAction Stop | Out-Null
                }
                $fixes += [ordered]@{ action = 'firewall-block-rule'; status = 'ok'; detail = $ruleName }
            } catch {
                $fixes += [ordered]@{ action = 'firewall-block-rule'; status = 'failed'; detail = $_.Exception.Message }
            }
        }
    }
    foreach ($p in $procResult) {
        if ($targetNames -contains ([string]$p.name).ToLower()) {
            $target = 'PID ' + $p.pid + ' (' + $p.name + ')'
            if ($PSCmdlet.ShouldProcess($target, 'Stop the detected agent process')) {
                try {
                    Stop-Process -Id $p.pid -Force -ErrorAction Stop
                    $fixes += [ordered]@{ action = 'stop-process'; status = 'ok'; detail = $target }
                } catch {
                    $fixes += [ordered]@{ action = 'stop-process'; status = 'failed'; detail = ($target + ': ' + $_.Exception.Message) }
                }
            }
        }
    }
}

# --- 7. OUTPUT ---

$report = [ordered]@{
    tool        = 'Check-OpenClaw'
    version     = $scriptVersion
    author      = 'Joe Shenouda'
    website     = 'https://www.shenouda.nl'
    generatedAt = (Get-Date).ToString('o')
    computer    = $env:COMPUTERNAME
    port        = $portResult
    processes   = @($procResult)
    configFolders = @($fileResult)
    persistence = $persistResult
    firewall    = @($firewallResult)
    portProxy   = @($portProxyResult)
    docker      = $dockerResult
    remote      = $remoteResult
    verdict     = $verdict
    exitCode    = $exitCode
    fixes       = @($fixes)
}

if ($Json) {
    $report | ConvertTo-Json -Depth 8
} elseif ($Quiet) {
    Write-Host ('OpenClaw detector: ' + $verdict.ToUpper() + ' (port 18789 listening: ' + $portResult.listening + ', processes: ' + $procResult.Count + ', config folders: ' + $fileResult.Count + ', warnings: ' + $hasWarnings + ')')
} else {
    Write-Host '----------------------------------------------------------------' -ForegroundColor DarkGray
    if ($isExposed) {
        Write-Host '  SECURITY ALERT: VULNERABILITIES DETECTED  ' -ForegroundColor White -BackgroundColor Red
        Write-Host ''
        Write-Host '  ACTION REQUIRED:' -ForegroundColor Red
        if ($portResult.listening) { Write-Host '  - Close port 18789 or block it with the firewall (or re-run with -Fix).' }
        if ($procResult.Count -gt 0) { Write-Host '  - Stop the processes listed above (or re-run with -Fix).' }
        if ($remoteResult -and $remoteResult.reachable) { Write-Host '  - The remote host exposes port 18789 - firewall it on that machine.' }
        if (@($dockerResult.portMappings).Count -gt 0) { Write-Host '  - Remove the published port mapping for 18789 from the Docker container.' }
    } elseif ($hasWarnings) {
        Write-Host '  WARNING: INDICATORS FOUND, PORT NOT EXPOSED  ' -ForegroundColor Black -BackgroundColor Yellow
        Write-Host ''
        if ($fileResult.Count -gt 0) { Write-Host '  - Review the config folders listed above for plaintext API keys and secrets.' }
        if (@($firewallResult).Count -gt 0 -or @($portProxyResult).Count -gt 0) { Write-Host '  - Check the firewall rules / port proxy entries that reference port 18789.' }
        if (@($persistResult.scheduledTasks).Count -gt 0 -or @($persistResult.runKeys).Count -gt 0) { Write-Host '  - Review the startup tasks and Run keys listed above.' }
    } else {
        Write-Host '  SYSTEM SECURE: NO THREATS DETECTED  ' -ForegroundColor Black -BackgroundColor Green
        Write-Host ''
        Write-Host '  You are safe from the OpenClaw/MoltBot vulnerability.' -ForegroundColor Green
    }
    if ($fixes.Count -gt 0) {
        Write-Host ''
        Write-Host '  Fixes:' -ForegroundColor Cyan
        foreach ($fx in $fixes) {
            $col = if ($fx.status -eq 'ok') { 'Green' } else { 'Red' }
            Write-Host ('   [' + $fx.status.ToUpper() + '] ' + $fx.action + ': ' + $fx.detail) -ForegroundColor $col
        }
    }
    Write-Host '----------------------------------------------------------------' -ForegroundColor DarkGray
    Write-Host 'Tool provided by Joe Shenouda | shenouda.nl' -ForegroundColor DarkGray
    Write-Host ''
}

if (-not $NoPause -and -not $Json -and -not $Quiet) {
    Read-Host -Prompt 'Press Enter to exit' | Out-Null
}
exit $exitCode
