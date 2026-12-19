#!/usr/bin/env bash
# Runs a command, prints its output and also reports it as a workflow
# annotation so that it can be read through the checks API.
# Usage: winacl-run.sh "<title>" <command> [args...]
title="$1"
shift
out="$(mktemp)"
"$@" >"$out" 2>&1
rc=$?
cat "$out"
level=notice
[ "$rc" -ne 0 ] && level=error
if [ "$level" = error ]; then
  msg="$(head -c 55000 "$out")"
else
  msg="$(tail -c 55000 "$out")"
fi
msg="${msg//'%'/'%25'}"
msg="${msg//$'\r'/'%0D'}"
msg="${msg//$'\n'/'%0A'}"
echo "::${level} title=${title} (exit ${rc})::${msg}"
exit "$rc"
