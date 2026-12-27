#!/usr/bin/env bash
# OpenClaw / MoltBot / ClawdBot & Rogue Local MCP Security Detector (macOS / Linux)
# Read-only forensic scanner matching Check-OpenClaw.ps1 exit codes:
#   0 = clean | 1 = warning (artifacts/keys/persistence) | 2 = exposed (port 18789 / active agent)
set -uo pipefail

VERSION="1.3.0"
JSON_MODE=0
QUIET_MODE=0
SCAN_HOME="${HOME:-/root}"
PRIMARY_PORT=18789
EXTRA_AGENT_PORTS="3001,8081,11434"
SKIP_NET=0

usage() {
  cat <<'EOF'
Usage: ./check-openclaw.sh [--json] [--quiet] [--home DIR] [--skip-net]
  --json       Emit machine-readable JSON report to stdout
  --quiet      Print only a single verdict line (or pure JSON with --json)
  --home DIR   Override home directory for offline/fixture scanning
  --skip-net   Skip live socket/process inspection (file/persistence audit only)
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --json) JSON_MODE=1; shift ;;
    --quiet) QUIET_MODE=1; shift ;;
    --home) SCAN_HOME="${2:?missing DIR}"; shift 2 ;;
    --skip-net) SKIP_NET=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
done

json_escape() {
  local s="$1"
  s="${s//\\/\\\\}"
  s="${s//\"/\\\"}"
  s="${s//$'\n'/\\n}"
  s="${s//$'\r'/}"
  s="${s//$'\t'/\\t}"
  printf '%s' "$s"
}

PORT_LISTENING="false"
PORT_EXPOSED="false"
PORT_ADDR=""
ROGUE_PORTS=()
PROCESS_HITS=()
CONFIG_FOLDERS=()
KEY_LEAKS=()
PERSISTENCE_HITS=()
DOCKER_HITS=()

# 1. Network port scan (TCP 18789 + exposed 0.0.0.0/:: AI-agent/MCP ports)
if [[ $SKIP_NET -eq 0 ]]; then
  NET_RAW=""
  if command -v ss >/dev/null 2>&1; then
    NET_RAW="$(ss -ltn 2>/dev/null || true)"
  elif command -v lsof >/dev/null 2>&1; then
    NET_RAW="$(lsof -nP -iTCP -sTCP:LISTEN 2>/dev/null || true)"
  elif command -v netstat >/dev/null 2>&1; then
    NET_RAW="$(netstat -ltn 2>/dev/null || true)"
  fi

  if [[ -n "$NET_RAW" ]]; then
    while IFS= read -r line; do
      if [[ "$line" =~ :${PRIMARY_PORT}([[:space:]]|$) ]]; then
        PORT_LISTENING="true"
        PORT_ADDR="$(printf '%s' "$line" | awk '{print $4}')"
        if [[ "$line" == *"0.0.0.0:${PRIMARY_PORT}"* || "$line" == *"[::]:${PRIMARY_PORT}"* || "$line" == "*:${PRIMARY_PORT}"* ]]; then
          PORT_EXPOSED="true"
        fi
      fi
      IFS=',' read -ra EPORTS <<< "$EXTRA_AGENT_PORTS"
      for ep in "${EPORTS[@]}"; do
        if [[ "$line" == *"0.0.0.0:${ep}"* || "$line" == *"[::]:${ep}"* || "$line" == "*:${ep}"* ]]; then
          ROGUE_PORTS+=("0.0.0.0:${ep}")
        fi
      done
    done <<< "$NET_RAW"
  fi

  # 2. Running process check
  if command -v ps >/dev/null 2>&1; then
    while IFS= read -r pline; do
      [[ -z "$pline" ]] && continue
      [[ "$pline" == *"check-openclaw.sh"* ]] && continue
      if printf '%s' "$pline" | grep -qiE '(openclaw|moltbot|clawdbot)'; then
        PROCESS_HITS+=("$(printf '%s' "$pline" | tr -s ' ' | cut -c1-140)")
      fi
    done < <(ps -eo pid,comm,args 2>/dev/null || true)
  fi

  # 3. Docker check
  if command -v docker >/dev/null 2>&1; then
    while IFS= read -r dline; do
      [[ -z "$dline" ]] && continue
      if printf '%s' "$dline" | grep -qiE '(openclaw|moltbot|clawdbot|18789)'; then
        DOCKER_HITS+=("$dline")
      fi
    done < <(docker ps --format '{{.Names}} ({{.Image}}) {{.Ports}}' 2>/dev/null || true)
  fi
fi

# 4. File forensics & plaintext API-key store audit (redacted)
CANDIDATE_DIRS=(
  "$SCAN_HOME/.openclaw"
  "$SCAN_HOME/.moltbot"
  "$SCAN_HOME/.clawdbot"
  "$SCAN_HOME/openclaw"
  "$SCAN_HOME/moltbot"
  "$SCAN_HOME/clawdbot"
  "$SCAN_HOME/.config/openclaw"
  "$SCAN_HOME/.config/moltbot"
  "$SCAN_HOME/.config/clawdbot"
)

SECRET_PATTERN='(AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9_]{36,}|sk-(proj-|ant-)?[A-Za-z0-9_-]{24,}|-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----)'

for d in "${CANDIDATE_DIRS[@]}"; do
  if [[ -d "$d" ]]; then
    CONFIG_FOLDERS+=("$d")
    while IFS= read -r f; do
      [[ -f "$f" ]] || continue
      if grep -qE "$SECRET_PATTERN" "$f" 2>/dev/null; then
        KEY_LEAKS+=("${f} [REDACTED]")
      fi
    done < <(find "$d" -maxdepth 3 -type f 2>/dev/null || true)
  fi
done

# Audit common local MCP client configs for hardcoded plaintext secrets
MCP_CONFIGS=(
  "$SCAN_HOME/.cursor/mcp.json"
  "$SCAN_HOME/.config/claude/claude_desktop_config.json"
  "$SCAN_HOME/Library/Application Support/Claude/claude_desktop_config.json"
  "$SCAN_HOME/.mcp.json"
)
for mf in "${MCP_CONFIGS[@]}"; do
  if [[ -f "$mf" ]]; then
    if grep -qE "$SECRET_PATTERN" "$mf" 2>/dev/null; then
      KEY_LEAKS+=("${mf} (MCP config) [REDACTED]")
    fi
  fi
done

# 5. Persistence audit (systemd user units, macOS LaunchAgents)
for pdir in "$SCAN_HOME/.config/systemd/user" "$SCAN_HOME/Library/LaunchAgents"; do
  if [[ -d "$pdir" ]]; then
    while IFS= read -r pf; do
      [[ -f "$pf" ]] || continue
      if grep -qiE '(openclaw|moltbot|clawdbot|18789)' "$pf" 2>/dev/null; then
        PERSISTENCE_HITS+=("$pf")
      fi
    done < <(find "$pdir" -maxdepth 2 -type f 2>/dev/null || true)
  fi
done

# Determine verdict & exit code
VERDICT="clean"
EXIT_CODE=0
if [[ "$PORT_LISTENING" == "true" || ${#PROCESS_HITS[@]} -gt 0 || ${#DOCKER_HITS[@]} -gt 0 ]]; then
  VERDICT="exposed"
  EXIT_CODE=2
elif [[ ${#CONFIG_FOLDERS[@]} -gt 0 || ${#KEY_LEAKS[@]} -gt 0 || ${#PERSISTENCE_HITS[@]} -gt 0 || ${#ROGUE_PORTS[@]} -gt 0 ]]; then
  VERDICT="warning"
  EXIT_CODE=1
fi

HOST_NAME="$(hostname 2>/dev/null || echo unknown)"
GEN_AT="$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
OS_NAME="$(uname -s 2>/dev/null || echo Unix)"

json_array() {
  local first=1
  printf '['
  for item in "$@"; do
    [[ $first -eq 0 ]] && printf ','
    first=0
    printf '"%s"' "$(json_escape "$item")"
  done
  printf ']'
}

if [[ $JSON_MODE -eq 1 ]]; then
  printf '{"tool":"Check-OpenClaw","platform":"%s","version":"%s","generatedAt":"%s","computer":"%s","port":{"port":%d,"listening":%s,"exposed":%s,"localAddress":"%s"},"rogueAgentPorts":%s,"processes":%s,"configFolders":%s,"plaintextKeyStores":%s,"persistence":%s,"docker":%s,"verdict":"%s","exitCode":%d}\n' \
    "$(json_escape "$OS_NAME")" \
    "$VERSION" \
    "$GEN_AT" \
    "$(json_escape "$HOST_NAME")" \
    "$PRIMARY_PORT" \
    "$PORT_LISTENING" \
    "$PORT_EXPOSED" \
    "$(json_escape "$PORT_ADDR")" \
    "$(json_array "${ROGUE_PORTS[@]}")" \
    "$(json_array "${PROCESS_HITS[@]}")" \
    "$(json_array "${CONFIG_FOLDERS[@]}")" \
    "$(json_array "${KEY_LEAKS[@]}")" \
    "$(json_array "${PERSISTENCE_HITS[@]}")" \
    "$(json_array "${DOCKER_HITS[@]}")" \
    "$VERDICT" \
    "$EXIT_CODE"
  exit "$EXIT_CODE"
fi

VERDICT_UP="$(printf '%s' "$VERDICT" | tr '[:lower:]' '[:upper:]')"
if [[ $QUIET_MODE -eq 1 ]]; then
  echo "OpenClaw detector: ${VERDICT_UP} (port18789=${PORT_LISTENING}, folders=${#CONFIG_FOLDERS[@]}, keyLeaks=${#KEY_LEAKS[@]}, persistence=${#PERSISTENCE_HITS[@]})"
  exit "$EXIT_CODE"
fi

echo "================================================================"
echo " OpenClaw / MoltBot / ClawdBot & MCP Detector v${VERSION} (${OS_NAME})"
echo " Host: ${HOST_NAME} | Verdict: ${VERDICT_UP}"
echo "================================================================"
echo " TCP 18789 listening : ${PORT_LISTENING} (publicly exposed: ${PORT_EXPOSED})"
echo " Rogue public ports  : ${#ROGUE_PORTS[@]}"
echo " Active processes    : ${#PROCESS_HITS[@]}"
echo " Config folders      : ${#CONFIG_FOLDERS[@]}"
echo " Plaintext key files : ${#KEY_LEAKS[@]}"
echo " Persistence entries : ${#PERSISTENCE_HITS[@]}"
echo " Docker matches      : ${#DOCKER_HITS[@]}"
exit "$EXIT_CODE"
