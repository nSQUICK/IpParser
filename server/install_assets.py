from __future__ import annotations

import io
import tarfile
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[1]
AGENT_BUNDLE_ITEMS = [
    PROJECT_ROOT / "agent",
    PROJECT_ROOT / "agent_vendor",
    PROJECT_ROOT / "shared",
    PROJECT_ROOT / "requirements-agent.txt",
]


def build_agent_bundle() -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
        for item in AGENT_BUNDLE_ITEMS:
            if item.is_dir():
                for path in item.rglob("*"):
                    if path.is_dir():
                        continue
                    if "__pycache__" in path.parts or path.suffix in {".pyc", ".pyo"}:
                        continue
                    archive.add(path, arcname=path.relative_to(PROJECT_ROOT).as_posix())
            else:
                archive.add(item, arcname=item.relative_to(PROJECT_ROOT).as_posix())
    return buffer.getvalue()


def render_termux_install_script(public_base_url: str) -> str:
    return f"""#!/data/data/com.termux/files/usr/bin/bash
set -euo pipefail

DEFAULT_SERVER_URL="{public_base_url.rstrip('/')}"
INSTALL_DIR="${{HOME}}/ipparser-agent"
SERVER_URL="$DEFAULT_SERVER_URL"
AGENT_ID=""
AGENT_TOKEN=""
MOBILE_INTERFACE=""
AGENT_VERSION="termux-install"

have_command() {{
  command -v "$1" >/dev/null 2>&1
}}

python_has_ssl() {{
  "$1" - <<'PY' >/dev/null 2>&1
import ssl
print(ssl.OPENSSL_VERSION)
PY
}}

have_vendored_requests() {{
  [[ -f "$INSTALL_DIR/agent_vendor/requests/__init__.py" ]]
}}

check_required_tools() {{
  local missing=0
  for tool in python tar ip su; do
    if ! have_command "$tool"; then
      echo "Missing required command: $tool" >&2
      missing=1
    fi
  done
  return $missing
}}

download_with_python() {{
  local url="$1"
  local dest="$2"
  python - "$url" "$dest" <<'PY'
import sys
import urllib.request

url = sys.argv[1]
dest = sys.argv[2]
with urllib.request.urlopen(url, timeout=120) as response, open(dest, "wb") as fh:
    fh.write(response.read())
PY
}}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --server-url)
      SERVER_URL="$2"
      shift 2
      ;;
    --agent-id)
      AGENT_ID="$2"
      shift 2
      ;;
    --agent-token)
      AGENT_TOKEN="$2"
      shift 2
      ;;
    --mobile-interface)
      MOBILE_INTERFACE="$2"
      shift 2
      ;;
    --install-dir)
      INSTALL_DIR="$2"
      shift 2
      ;;
    --agent-version)
      AGENT_VERSION="$2"
      shift 2
      ;;
    *)
      echo "Unknown argument: $1" >&2
      exit 1
      ;;
  esac
done

if [[ -z "$AGENT_ID" || -z "$AGENT_TOKEN" || -z "$MOBILE_INTERFACE" ]]; then
  echo "Usage: curl -fsSL $DEFAULT_SERVER_URL/api/install/termux.sh | bash -s -- --agent-id android-node-1 --agent-token TOKEN --mobile-interface rmnet_data0 [--server-url URL] [--install-dir DIR]" >&2
  exit 1
fi

if check_required_tools; then
  echo "Required tools already present; skipping Termux package install."
else
  echo "Trying to install missing Termux packages..."
  if pkg update -y && pkg install -y python curl iproute2 inetutils tar tsu termux-api; then
    echo "Termux packages installed."
  else
    echo "Termux repositories are unavailable; continuing with existing tools." >&2
    if ! check_required_tools; then
      echo "Cannot continue: required tools are still missing." >&2
      exit 1
    fi
  fi
fi

mkdir -p "$INSTALL_DIR" "$INSTALL_DIR/logs"

TMP_ARCHIVE="$(mktemp "$INSTALL_DIR/agent.XXXXXX.tar.gz")"
download_with_python "$SERVER_URL/api/install/agent.tar.gz" "$TMP_ARCHIVE"
tar -xzf "$TMP_ARCHIVE" -C "$INSTALL_DIR"
rm -f "$TMP_ARCHIVE"

if [[ ! -x "$INSTALL_DIR/.venv/bin/python" ]]; then
  python -m venv "$INSTALL_DIR/.venv"
fi

if python_has_ssl "$INSTALL_DIR/.venv/bin/python"; then
  if "$INSTALL_DIR/.venv/bin/python" -m pip install --upgrade pip setuptools wheel && \
     "$INSTALL_DIR/.venv/bin/python" -m pip install -r "$INSTALL_DIR/requirements-agent.txt"; then
    echo "Python dependencies installed via pip."
  elif have_vendored_requests; then
    echo "pip install failed; using vendored agent dependencies."
  else
    echo "pip install failed and vendored dependencies are missing." >&2
    exit 1
  fi
elif have_vendored_requests; then
  echo "Python SSL is unavailable; using vendored agent dependencies."
else
  echo "Python SSL is unavailable and vendored dependencies are missing." >&2
  exit 1
fi

cat > "$INSTALL_DIR/agent.env" <<EOF
export IPPARSER_SERVER_URL="$SERVER_URL"
export IPPARSER_AGENT_ID="$AGENT_ID"
export IPPARSER_AGENT_TOKEN="$AGENT_TOKEN"
export IPPARSER_MOBILE_INTERFACE="$MOBILE_INTERFACE"
export IPPARSER_AGENT_HOME="$INSTALL_DIR"
export IPPARSER_AGENT_LOG="$INSTALL_DIR/logs/agent.log"
export IPPARSER_AGENT_VERSION="$AGENT_VERSION"
export IPPARSER_POLL_INTERVAL="10"
export IPPARSER_HEARTBEAT_INTERVAL="30"
export IPPARSER_CONTROL_INTERVAL="5"
export IPPARSER_TASK_LIMIT="16"
export IPPARSER_PROBE_WORKERS="16"
export PYTHONPATH="$INSTALL_DIR/agent_vendor\\${{PYTHONPATH:+:\\$PYTHONPATH}}"
EOF

cat > "$INSTALL_DIR/run-agent-root.sh" <<'EOF'
#!/system/bin/sh
PREFIX="/data/data/com.termux/files/usr"
HOME_DIR="/data/data/com.termux/files/home"
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname "$0")" && pwd)
INSTALL_DIR="$SCRIPT_DIR"
export PATH="$PREFIX/bin:$PATH"
export LD_LIBRARY_PATH="$PREFIX/lib"
export HOME="$HOME_DIR"
. "$INSTALL_DIR/agent.env"
cd "$INSTALL_DIR"
exec "$INSTALL_DIR/.venv/bin/python" -m agent.main
EOF

cat > "$INSTALL_DIR/agent-supervisor.sh" <<'EOF'
#!/data/data/com.termux/files/usr/bin/bash
set -u
SCRIPT_DIR="$(CDPATH= cd -- "$(dirname "$0")" && pwd)"
INSTALL_DIR="$SCRIPT_DIR"
ROOT_SCRIPT="$INSTALL_DIR/run-agent-root.sh"
mkdir -p "$INSTALL_DIR/logs"

if command -v termux-wake-lock >/dev/null 2>&1; then
  termux-wake-lock || true
fi

run_agent_once() {{
  if command -v tsu >/dev/null 2>&1 && tsu -c 'id >/dev/null 2>&1' >/dev/null 2>&1; then
    tsu -c "sh '$ROOT_SCRIPT'"
    return $?
  fi
  if su -c 'id >/dev/null 2>&1' >/dev/null 2>&1; then
    su -c "sh '$ROOT_SCRIPT'"
    return $?
  fi
  if su 0 sh -c 'id >/dev/null 2>&1' >/dev/null 2>&1; then
    su 0 sh "$ROOT_SCRIPT"
    return $?
  fi
  if su root sh -c 'id >/dev/null 2>&1' >/dev/null 2>&1; then
    su root sh "$ROOT_SCRIPT"
    return $?
  fi
  echo "$(date -Iseconds) Could not find a working root launcher (tried tsu, su -c, su 0 sh, su root sh)." >> "$INSTALL_DIR/logs/supervisor.out"
  return 1
}}

while true; do
  echo "$(date -Iseconds) starting root agent process" >> "$INSTALL_DIR/logs/supervisor.out"
  run_agent_once >> "$INSTALL_DIR/logs/agent.out" 2>&1
  status=$?
  echo "$(date -Iseconds) root agent exited with status $status; restarting in 5s" >> "$INSTALL_DIR/logs/supervisor.out"
  sleep 5
done
EOF

cat > "$INSTALL_DIR/start-agent.sh" <<'EOF'
#!/data/data/com.termux/files/usr/bin/bash
set -euo pipefail
SCRIPT_DIR="$(CDPATH= cd -- "$(dirname "$0")" && pwd)"
INSTALL_DIR="$SCRIPT_DIR"
SUPERVISOR_SCRIPT="$INSTALL_DIR/agent-supervisor.sh"
SUPERVISOR_PID_FILE="$INSTALL_DIR/agent-supervisor.pid"
mkdir -p "$INSTALL_DIR/logs"
if command -v termux-wake-lock >/dev/null 2>&1; then
  termux-wake-lock || true
fi
if [[ -f "$SUPERVISOR_PID_FILE" ]]; then
  old_pid="$(cat "$SUPERVISOR_PID_FILE" 2>/dev/null || true)"
  if [[ -n "$old_pid" ]] && kill -0 "$old_pid" >/dev/null 2>&1; then
    echo "Agent supervisor already running: pid $old_pid"
    exit 0
  fi
fi
nohup "$SUPERVISOR_SCRIPT" >> "$INSTALL_DIR/logs/supervisor.out" 2>&1 &
echo $! > "$SUPERVISOR_PID_FILE"
echo "Agent supervisor started. Logs: $INSTALL_DIR/logs/agent.out and $INSTALL_DIR/logs/supervisor.out"
EOF

cat > "$INSTALL_DIR/stop-agent.sh" <<'EOF'
#!/data/data/com.termux/files/usr/bin/bash
set -euo pipefail
SCRIPT_DIR="$(CDPATH= cd -- "$(dirname "$0")" && pwd)"
INSTALL_DIR="$SCRIPT_DIR"
if [[ -f "$INSTALL_DIR/agent-supervisor.pid" ]]; then
  pid="$(cat "$INSTALL_DIR/agent-supervisor.pid" 2>/dev/null || true)"
  if [[ -n "$pid" ]] && kill -0 "$pid" >/dev/null 2>&1; then
    kill "$pid" || true
  fi
  rm -f "$INSTALL_DIR/agent-supervisor.pid"
fi
pkill -f "python -m agent.main" >/dev/null 2>&1 || true
echo "Agent stopped."
EOF

cat > "$INSTALL_DIR/boot-agent.sh" <<'EOF'
#!/data/data/com.termux/files/usr/bin/bash
SCRIPT_DIR="$(CDPATH= cd -- "$(dirname "$0")" && pwd)"
INSTALL_DIR="$SCRIPT_DIR"
mkdir -p "$INSTALL_DIR/logs"
sleep 20
"$INSTALL_DIR/start-agent.sh" >> "$INSTALL_DIR/logs/boot.out" 2>&1
EOF

cat > "$INSTALL_DIR/update-agent.sh" <<'EOF'
#!/data/data/com.termux/files/usr/bin/bash
set -euo pipefail
SCRIPT_DIR="$(CDPATH= cd -- "$(dirname "$0")" && pwd)"
INSTALL_DIR="$SCRIPT_DIR"

python_has_ssl() {{
  "$1" - <<'PY' >/dev/null 2>&1
import ssl
print(ssl.OPENSSL_VERSION)
PY
}}

have_vendored_requests() {{
  [[ -f "$INSTALL_DIR/agent_vendor/requests/__init__.py" ]]
}}

. "$INSTALL_DIR/agent.env"
TMP_ARCHIVE="$(mktemp "$INSTALL_DIR/agent.XXXXXX.tar.gz")"
python - "$IPPARSER_SERVER_URL/api/install/agent.tar.gz" "$TMP_ARCHIVE" <<'PY'
import sys
import urllib.request

url = sys.argv[1]
dest = sys.argv[2]
with urllib.request.urlopen(url, timeout=120) as response, open(dest, "wb") as fh:
    fh.write(response.read())
PY
tar -xzf "$TMP_ARCHIVE" -C "$INSTALL_DIR"
rm -f "$TMP_ARCHIVE"
if python_has_ssl "$INSTALL_DIR/.venv/bin/python"; then
  if "$INSTALL_DIR/.venv/bin/python" -m pip install -r "$INSTALL_DIR/requirements-agent.txt"; then
    echo "Python dependencies installed via pip."
  elif have_vendored_requests; then
    echo "pip install failed; using vendored agent dependencies."
  else
    echo "pip install failed and vendored dependencies are missing." >&2
    exit 1
  fi
elif have_vendored_requests; then
  echo "Python SSL is unavailable; using vendored agent dependencies."
else
  echo "Python SSL is unavailable and vendored dependencies are missing." >&2
  exit 1
fi
echo "Agent files updated."
echo "Use remote command restart or run $INSTALL_DIR/start-agent.sh after stopping the old process."
EOF

BOOT_DIR="$HOME/.termux/boot"
mkdir -p "$BOOT_DIR"
cat > "$BOOT_DIR/ipparser-agent" <<EOF
#!/data/data/com.termux/files/usr/bin/bash
"$INSTALL_DIR/boot-agent.sh"
EOF

chmod +x "$INSTALL_DIR/run-agent-root.sh" "$INSTALL_DIR/agent-supervisor.sh" "$INSTALL_DIR/start-agent.sh" "$INSTALL_DIR/stop-agent.sh" "$INSTALL_DIR/boot-agent.sh" "$INSTALL_DIR/update-agent.sh" "$BOOT_DIR/ipparser-agent"
"$INSTALL_DIR/start-agent.sh"
echo "Install complete."
echo "Show logs: tail -f $INSTALL_DIR/logs/agent.out"
echo "Autostart file: $BOOT_DIR/ipparser-agent"
echo "For reboot autostart, install/open the Termux:Boot app once and disable battery optimization for Termux/Termux:Boot."
"""
