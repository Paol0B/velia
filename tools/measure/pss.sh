#!/usr/bin/env bash
# Sum PSS/USS of a process and all its descendants from /proc/<pid>/smaps_rollup.
# Usage: pss.sh <pid>
set -euo pipefail

if [ "$#" -ne 1 ] || ! [[ "$1" =~ ^[0-9]+$ ]]; then
    echo "usage: $0 <pid>" >&2
    exit 2
fi
root=$1
[ -d "/proc/$root" ] || { echo "no such process: $root" >&2; exit 1; }

# Build the parent map from /proc/*/stat. The comm field may contain spaces and
# parentheses, so strip everything up to the last ") " before splitting.
declare -A children
for statf in /proc/[0-9]*/stat; do
    pid=${statf#/proc/}
    pid=${pid%/stat}
    { read -r line <"$statf"; } 2>/dev/null || continue
    rest=${line##*) }
    read -r _state ppid _ <<<"$rest"
    [ -n "$ppid" ] || continue
    children[$ppid]+="$pid "
done

pids=()
queue=("$root")
while [ "${#queue[@]}" -gt 0 ]; do
    cur=${queue[0]}
    queue=("${queue[@]:1}")
    pids+=("$cur")
    for c in ${children[$cur]:-}; do
        queue+=("$c")
    done
done

pss=0
uss=0
for pid in "${pids[@]}"; do
    f=/proc/$pid/smaps_rollup
    [ -r "$f" ] || continue
    while read -r key val _; do
        case $key in
            Pss:) pss=$((pss + val)) ;;
            Private_Clean:|Private_Dirty:) uss=$((uss + val)) ;;
        esac
    done <"$f" 2>/dev/null || true
done

awk -v pid="$root" -v pss="$pss" -v uss="$uss" \
    'BEGIN { printf "pid=%s pss_kb=%d pss_mb=%.1f uss_kb=%d\n", pid, pss, pss/1024, uss }'
