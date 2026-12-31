#!/bin/bash
# Persistent DCMP worker launcher.
# Detaches dcmpd (new session via setsid + nohup, IO to dcmp_live.log) so it
# keeps running — registered + heartbeating to the DCMP gate — after this
# script returns. Run with:  bash /root/earnapp2/dcmp_run.sh
set -u
cd /root/earnapp2 || exit 1

# Stop any stale instance (exact-name match; never matches this script).
if pgrep -x dcmpd >/dev/null 2>&1; then
    pkill -x dcmpd
    sleep 1
fi

# Fresh log for the new run.
: > dcmp_live.log

# Detach and run: new session (setsid) + ignore HUP (nohup) + backgrounded.
setsid nohup ./dcmpd --verbose --uuid "$(cat dcmp_uuid)" >> dcmp_live.log 2>&1 < /dev/null &

echo "dcmpd launched detached (uuid=$(cat dcmp_uuid))"