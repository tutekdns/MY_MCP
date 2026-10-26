#!/usr/bin/env bash
# Installs zixuantemp/flarevm-mcp inside WSL (Kali) for the CURRENT WSL user and writes its .env.
# Called by install.ps1 (Windows host). The VM password arrives on stdin (never on the command line).
#
#   flarevm_mcp_setup.sh <repo> <vm_ip> <vm_user> <vmx_windows_path> <vmrun_wsl_path> <host_ip> <win_profile_wsl>
#
# Packages (python3-venv, git, smbclient) are installed separately as root by install.ps1.
set -euo pipefail
REPO="$1"; VMIP="$2"; VMUSER="$3"; VMX="$4"; VMRUN="$5"; HOSTIP="$6"; WINPROFILE="$7"
IFS= read -r PW || true
[ -n "$PW" ] || { echo "no password on stdin" >&2; exit 2; }

DIR="$HOME/flarevm-mcp"
STATE="$HOME/.flarevm-mcp"
VENV="$STATE/venv"
mkdir -p "$STATE"

if [ -d "$DIR/.git" ]; then git -C "$DIR" pull --ff-only --quiet; else git clone --quiet "$REPO" "$DIR"; fi
[ -d "$VENV" ] || python3 -m venv "$VENV"
"$VENV/bin/pip" install --quiet --upgrade pip
"$VENV/bin/pip" install --quiet -e "$DIR"

# vmrun wrapper: flarevm-mcp's .env loader strips quotes, so a path with spaces cannot be quoted
# inside FLAREVM_SNAPSHOT_*_CMD. The wrapper has no spaces in its own path.
cat > "$STATE/vmrun" <<EOF
#!/usr/bin/env bash
exec "$VMRUN" "\$@"
EOF
chmod 755 "$STATE/vmrun"

# transfer folders (upload: host → VM, download: VM → host); Windows Desktop subfolders for convenience
UP_WIN="$WINPROFILE/Desktop/flarevm_upload"
DOWN_WIN="$WINPROFILE/Desktop/flarevm_analysis"
mkdir -p "$HOME/Desktop" "$HOME/Downloads" "$HOME/Desktop/analysis" "$UP_WIN" "$DOWN_WIN"

umask 077
cat > "$DIR/.env" <<EOF
# written by MY_MCP install.ps1 — contains the VM password; keep this file private (chmod 600)
FLAREVM_HOST=$VMIP
FLAREVM_USER=$VMUSER
FLAREVM_PASSWORD=$PW
FLAREVM_SMB_SHARE=KaliShare
FLAREVM_SMB_LOCAL_PATH=C:\\Share
KALI_IP=$HOSTIP
FLAREVM_VM_ID=$VMX
FLAREVM_SNAPSHOT_LIST_CMD=$STATE/vmrun -T ws listSnapshots {vm}
FLAREVM_SNAPSHOT_REVERT_CMD=$STATE/vmrun -T ws revertToSnapshot {vm} {name}
FLAREVM_SNAPSHOT_CREATE_CMD=$STATE/vmrun -T ws snapshot {vm} {name}
FLAREVM_CLEAN_SNAPSHOT=clean
FLAREVM_ALLOWED_UPLOAD_ROOTS=$HOME/Desktop:$HOME/Downloads:$UP_WIN
FLAREVM_ALLOWED_DOWNLOAD_ROOTS=$HOME/Desktop/analysis:$DOWN_WIN
EOF
chmod 600 "$DIR/.env"
PW=""

# smoke test: the server refuses to start without FLAREVM_HOST; config import must succeed
"$VENV/bin/python" -c "import sys; sys.path.insert(0, '$DIR'); from flarevm_mcp import config; config.require_host(); print('config ok:', config.winrm_endpoint())"
echo "COMMAND=$VENV/bin/flarevm-mcp"
