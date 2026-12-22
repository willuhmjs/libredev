#!/bin/bash
# Start Coder's agentssh server and prove it accepts a real SSH session.
set -euo pipefail

mkdir -p /home/coder/workspace
LOG=/tmp/libredev-coder-ssh.log
libredev-coder-ssh >"$LOG" 2>&1 &
pid=$!

for _ in {1..40}; do
    if ! kill -0 "$pid" 2>/dev/null; then
        cat "$LOG" >&2
        exit 1
    fi
    if ssh -p 2222 \
        -o BatchMode=yes \
        -o ConnectTimeout=1 \
        -o StrictHostKeyChecking=no \
        -o UserKnownHostsFile=/dev/null \
        -o PreferredAuthentications=none \
        -o LogLevel=ERROR \
        coder@127.0.0.1 true >/dev/null 2>&1; then
        exit 0
    fi
    sleep 0.25
done

cat "$LOG" >&2
exit 1
