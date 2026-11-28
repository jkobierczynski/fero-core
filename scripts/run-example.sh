#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Phase 1 check: start a throw-away unprivileged sshd on a high port and run
# the headless example against it (uname -a in a PTY, screen grid printed).
# Usage: scripts/run-example.sh [path-to-sshd]
set -euo pipefail

SSHD=${1:-${FERO_TEST_SSHD:-}}
if [ -z "$SSHD" ]; then
  for c in /usr/sbin/sshd /c/Windows/System32/OpenSSH/sshd.exe /usr/bin/sshd; do
    [ -x "$c" ] && SSHD=$c && break
  done
fi
[ -n "$SSHD" ] || { echo "no sshd found" >&2; exit 1; }
if command -v cygpath >/dev/null; then SSHD=$(cygpath -u "$SSHD"); fi
echo "using sshd: $SSHD"
BIN=$(dirname "$SSHD")
KEYGEN=$BIN/ssh-keygen; [ -x "$KEYGEN" ] || KEYGEN=$(command -v ssh-keygen)

D=$(mktemp -d)
if command -v cygpath >/dev/null; then DM=$(cygpath -m "$D"); else DM=$D; fi
trap '[ -f "$D/bgpid" ] && kill "$(cat "$D/bgpid")" 2>/dev/null; rm -rf "$D"' EXIT

"$KEYGEN" -q -t ed25519 -N '' -C host -f "$DM/host"
"$KEYGEN" -q -t ed25519 -N '' -C user -f "$DM/user"
cp "$D/user.pub" "$D/authorized_keys"
PORT=$(( 20000 + RANDOM % 20000 ))
{
  echo "Port $PORT"
  echo "ListenAddress 127.0.0.1"
  echo "HostKey $DM/host"
  echo "AuthorizedKeysFile $DM/authorized_keys"
  echo "PidFile $DM/sshd.pid"
  echo "StrictModes no"
  echo "PasswordAuthentication no"
  echo "KbdInteractiveAuthentication no"
  case "$(uname -s)" in MINGW*|MSYS*|CYGWIN*) ;; *) echo "UsePAM no";; esac
} > "$D/sshd_config"
"$SSHD" -D -e -f "$DM/sshd_config" 2> "$D/sshd.log" &
echo $! > "$D/bgpid"
for _ in $(seq 1 100); do
  (echo > /dev/tcp/127.0.0.1/$PORT) 2>/dev/null && break
  sleep 0.1
done

# Trust the host key through a known_hosts file, as a real user would.
echo "[127.0.0.1]:$PORT $(cut -d' ' -f1,2 "$D/host.pub")" > "$D/known_hosts"

COMMAND="uname -a"
case "$(uname -s)" in MINGW*|MSYS*|CYGWIN*)
  # Win32-OpenSSH's ConPTY drops the output of a PTY command that exits
  # immediately. Show that the stock OpenSSH client sees the same, then
  # give ConPTY a moment to flush.
  echo "--- stock ssh.exe -tt, same server, command 'uname -a':"
  /c/Windows/System32/OpenSSH/ssh.exe -tt -i "$DM/user" -p "$PORT" \
    -o BatchMode=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$DM/known_hosts" \
    "$(whoami)@127.0.0.1" "uname -a" 2>&1 | od -c | head -20 || true
  echo "--- end stock ssh.exe"
  echo "--- Git for Windows ssh binaries:"; ls "/c/Program Files/Git/usr/bin/" | grep -i ssh || true
  echo "--- stock ssh.exe -tt with shell: uname -a; sleep 1"
  /c/Windows/System32/OpenSSH/ssh.exe -tt -i "$DM/user" -p "$PORT" \
    -o BatchMode=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$DM/known_hosts" \
    "$(whoami)@127.0.0.1" "uname -a; sleep 1" 2>&1 | od -c | head -20 || true
  COMMAND="uname -a; sleep 1"
  ;;
esac

cargo run -q --locked --example headless -- \
  --host 127.0.0.1 --port "$PORT" --user "$(whoami)" \
  --key "$DM/user" --known-hosts "$DM/known_hosts" \
  --command "$COMMAND" --cols 100 --rows 6 | tee "$D/out.txt"

grep -qiE "linux|darwin|mingw|msys|cygwin" "$D/out.txt" || { echo "uname output not found in grid" >&2; cat "$D/sshd.log" >&2; exit 1; }
echo "OK: headless example printed the screen grid"
