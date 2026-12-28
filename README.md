# 🛡️ OpenClaw / MoltBot / ClawdBot Security Detector

Project page: [www.shenouda.nl/clawdbot-moltbot-openclaw-detector](https://www.shenouda.nl/clawdbot-moltbot-openclaw-detector/).

[![OpenSSF Scorecard](https://raw.githubusercontent.com/joe-shenouda/joe-shenouda/main/assets/badges/scorecard-clawdbot-moltbot-openclaw-detector.svg)](https://securityscorecards.dev/viewer/?uri=github.com/joe-shenouda/clawdbot-moltbot-openclaw-detector)
[![CI](https://github.com/joe-shenouda/clawdbot-moltbot-openclaw-detector/actions/workflows/validate.yml/badge.svg?branch=main)](https://github.com/joe-shenouda/clawdbot-moltbot-openclaw-detector/actions/workflows/validate.yml)
[![PowerShell](https://img.shields.io/badge/PowerShell-5.1%2B-blue.svg?style=flat&logo=powershell)](https://github.com/joe-shenouda/clawdbot-moltbot-openclaw-detector)
[![Security](https://img.shields.io/badge/Security-Critical-red.svg?style=flat&logo=security)](https://github.com/joe-shenouda/clawdbot-moltbot-openclaw-detector)
[![License](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Author](https://img.shields.io/badge/Author-Joe%20Shenouda-orange.svg)](https://shenouda.nl)

> **URGENT:** Over **16,000 instances** of OpenClaw (formerly MoltBot & ClawdBot) are currently exposed to the public internet. This tool helps you verify if you are one of them.

![OpenClaw Detector cross-platform fleet rollup showing five Windows, macOS and Linux hosts](screenshot.png)

![Terminal demo: Check-OpenClaw.ps1, check-openclaw.sh, fleet_rollup.py and the Sentinel KQL hunting pack](terminal-demo.gif)

**v1.3 additions:** multi-host and CIDR scanning, the macOS/Linux companion scanner, a fleet rollup report and the Sentinel KQL hunting pack.

---

## 🚨 The Vulnerability
Popular self-hosted AI agents known as **OpenClaw**, **MoltBot**, or **ClawdBot** often bind their internal control port (`18789`) to `0.0.0.0` by default. 

**If this port is exposed, anyone on the internet can:**
* ❌ **Steal your API Keys** (OpenAI, Anthropic, etc.).
* ❌ **Read Private Logs** (WhatsApp, Discord, Telegram integrations).
* ❌ **Execute Remote Code** (RCE) on your host machine.

## ⚡ What This Tool Does
This PowerShell script performs a **deep forensic scan** of your Windows environment to detect traces of these vulnerable agents. It prints a colour-coded verdict, can emit JSON for automation, and exits with a meaningful status code.

### 🕵️ Inspection System:
1.  **Network Scan:** Checks if **TCP Port 18789** is listening and whether it is bound to the public internet (`0.0.0.0` or `::`), including the owning PID.
2.  **Process Analysis:** Scans running processes for `openclaw` / `moltbot` / `clawdbot` names and for `node.exe` processes running the bot's code.
3.  **File Forensics:** Searches the user profile for leftover configuration folders (`.openclaw`, `.moltbot`, `.clawdbot`, `clawdbot`, `moltbot`) that may contain plaintext secrets.
4.  **Persistence:** Checks scheduled tasks and the `Run` registry keys (HKCU, HKLM, WOW6432Node) for commands that reference the agent.
5.  **Firewall and port forwarding:** Lists enabled inbound `Allow` firewall rules for TCP 18789 and `netsh interface portproxy` entries (the usual WSL/Docker forwarding route).
6.  **Docker:** When Docker is installed, lists running containers that match the agent by name/image or publish port 18789.
7.  **Remote host (optional):** `-ComputerName <host>` tests whether TCP 18789 on another machine accepts a connection.

---

## 🚀 Quick Start (Run in 10 Seconds)

You do not need to be a developer to run this.

### Option A: Windows exe (easiest)

1. Download `Check-OpenClaw.exe` and `SHA256SUMS.txt` from the [latest tagged release](https://github.com/joe-shenouda/clawdbot-moltbot-openclaw-detector/releases/latest).
2. Verify the SHA-256 before running:
```powershell
(Get-FileHash .\Check-OpenClaw.exe -Algorithm SHA256).Hash.ToLower()   # must match SHA256SUMS.txt
```
3. Run `.\Check-OpenClaw.exe` from PowerShell or Command Prompt, or double-click it. It runs the exact `Check-OpenClaw.ps1` from the tagged commit and accepts the same options (for example `.\Check-OpenClaw.exe -Json -NoPause`). Elevation is only needed when `-Fix` adds the firewall rule.

The exe is built with PS2EXE from the tagged `Check-OpenClaw.ps1` and needs the built-in Windows PowerShell 5.1 runtime included with Windows 10/11. Builds are unsigned until code-signing certificate secrets are configured, so Windows SmartScreen may show an "Unknown publisher" warning; verify the SHA-256 first.

### Option B: PowerShell script (minor option)

1. Download `Check-OpenClaw.ps1` and `SHA256SUMS.txt` from the [latest tagged release](https://github.com/joe-shenouda/clawdbot-moltbot-openclaw-detector/releases/latest).
2. Verify the download before running (elevated or not):
```powershell
(Get-FileHash .\Check-OpenClaw.ps1 -Algorithm SHA256).Hash.ToLower()   # must match SHA256SUMS.txt
Get-AuthenticodeSignature .\Check-OpenClaw.ps1 | Format-List Status, StatusMessage, SignerCertificate   # Valid for signed builds; unsigned v1.3.0 assets report NotSigned
```
3. Run `.\Check-OpenClaw.ps1` from PowerShell. Elevation is only needed when `-Fix` adds the firewall rule. If the hash does not match, stop; do not run with elevated rights.

### Option C: Terminal (For Pros)
Clone the repo and run directly:
```powershell
git clone https://github.com/joe-shenouda/clawdbot-moltbot-openclaw-detector.git
cd clawdbot-moltbot-openclaw-detector
.\Check-OpenClaw.ps1
```

## Options

| Parameter | What it does |
|---|---|
| `-Json` | Print one JSON report to stdout instead of the interactive output (no banner, no colours) |
| `-Quiet` | Print only a single verdict line |
| `-Fix` | Safe remediation: add an inbound firewall **block** rule for TCP 18789 when the port is listening, and stop processes named openclaw / moltbot / clawdbot |
| `-WhatIf` | With `-Fix`: preview each action without changing anything |
| `-NoPause` | Do not wait for "Press Enter to exit" (automation, scheduled tasks, CI) |
| `-ComputerName <host>` | Also test whether TCP 18789 on this host name or IP accepts connections |

## Exit codes and JSON output

The script returns an exit code you can use in scripts and scheduled tasks:

| Exit code | Verdict | Meaning |
|---|---|---|
| `0` | `clean` | Port closed, no agent processes, no config folders or indicators |
| `1` | `warning` | Indicators found (config folders, startup entries, firewall allow rule or port proxy) but port 18789 is not listening |
| `2` | `exposed` | Port 18789 is listening, an agent process runs, or the remote host accepts connections on 18789 |

```powershell
# Machine-readable report (pipe it to jq or ConvertFrom-Json)
.\Check-OpenClaw.ps1 -Json -NoPause | ConvertFrom-Json

# Only the verdict line, for a login script or monitoring check
.\Check-OpenClaw.ps1 -Quiet -NoPause
if ($LASTEXITCODE -eq 2) { Write-Warning 'Port 18789 is exposed' }

# Check another machine on the network
.\Check-OpenClaw.ps1 -ComputerName fileserver -Quiet -NoPause
```

The JSON report contains `tool`, `version`, `generatedAt`, `computer`, `port` (`listening`, `exposed`, `localAddress`, `pid`), `processes`, `configFolders`, `persistence` (`scheduledTasks`, `runKeys`), `firewall`, `portProxy`, `docker` (`available`, `containers`, `portMappings`), `remote`, `verdict`, `exitCode` and `fixes`.

## Safe remediation (-Fix)

`-Fix` only touches what is clearly tied to this vulnerability:

- If port 18789 is listening, it adds the inbound firewall rule **Block OpenClaw port 18789 inbound** (TCP, any profile). The Windows Firewall default is to block unsolicited inbound traffic, so this rule keeps the port blocked even if the agent binds to `0.0.0.0`.
- Processes whose name is `openclaw`, `moltbot` or `clawdbot` are stopped. Generic `node.exe` processes are reported but never killed automatically, so unrelated Node apps are not affected.

Use `-Fix -WhatIf` first to see exactly what would happen. Adding the firewall rule needs an Administrator PowerShell; if it fails the result is shown as `[FAILED]` with the error message and the exit code stays the same.

## macOS & Linux Companion (`check-openclaw.sh`)

Run the read-only Bash scanner on macOS or Linux hosts to detect TCP 18789 exposure, rogue `0.0.0.0` AI-agent/MCP ports, running processes, leftover config folders, plaintext API-key stores (redacted in output), and `systemd`/`LaunchAgents` persistence:

```bash
chmod +x check-openclaw.sh
./check-openclaw.sh                 # human-readable report
./check-openclaw.sh --json          # machine-readable JSON (same 0/1/2 exit codes)
./check-openclaw.sh --quiet         # single verdict line
```

## Cross-Platform Fleet Rollup (`fleet_rollup.py`)

Combine JSON outputs from Windows (`Check-OpenClaw.ps1 -Json`) and macOS/Linux (`check-openclaw.sh --json`) into a standalone HTML executive dashboard or merged JSON summary:

```bash
python3 fleet_rollup.py ./host-reports/ --format html --out openclaw-fleet.html
python3 fleet_rollup.py ./host-reports/ --format json
```

## Microsoft Sentinel & Defender XDR KQL Pack

SOC teams can hunt across their entire endpoint fleet using [`detections/openclaw-sentinel.kql`](detections/openclaw-sentinel.kql) (covers TCP 18789 listeners, agent processes, plaintext config/MCP secret access, and Windows/macOS/Linux persistence).

## Tests and CI

The `Validate` workflow (`.github/workflows/validate.yml`) runs PSScriptAnalyzer and Pester (`tests/Check-OpenClaw.Tests.ps1`) on Windows. The macOS/Linux companion and fleet rollup are verified with:

```bash
python3 -m unittest discover -s tests -v
```
