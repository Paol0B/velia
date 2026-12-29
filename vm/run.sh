#!/usr/bin/env bash
# Run a program in the test VM as a transient systemd user unit and wait for it.
# The program may bring up a tunnel that holds the default route and cuts the SSH
# session, so it runs detached and is polled with a fresh SSH connection each time.
# Usage: run.sh [--env K=V]... <file> [arg...]
# The program may run 900 s; VELIA_RUN_MAX=<seconds> in the environment of run.sh changes the limit.
# run.sh looks at the program every 2 s with a new ssh session (a cgroup under user-1000.slice each time);
# VELIA_RUN_POLL=<seconds> changes that, for measures of what velia-helper does at rest.
# Exits with the exit code of the program. A failing program never reports success.
set -uo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
ssh_vm() { "$here/ssh.sh" "$@"; }
max_run=${VELIA_RUN_MAX:-900}
poll=${VELIA_RUN_POLL:-2}
[[ "$poll" =~ ^[0-9]+$ ]] && [ "$poll" -ge 1 ] || { echo "VELIA_RUN_POLL must be a number of seconds" >&2; exit 2; }
[[ "$max_run" =~ ^[0-9]+$ ]] || { echo "VELIA_RUN_MAX must be a number of seconds" >&2; exit 2; }

envs=()
while [ "$#" -gt 0 ]; do
    case "$1" in
        --env)
            [ "$#" -ge 2 ] || { echo "--env needs K=V" >&2; exit 2; }
            envs+=("$2")
            shift 2
            ;;
        *) break ;;
    esac
done
if [ "$#" -lt 1 ]; then
    echo "usage: $0 [--env K=V]... <file> [arg...]" >&2
    exit 2
fi
file=$1
shift
[ -f "$file" ] || { echo "not a file: $file" >&2; exit 2; }

name=$(printf '%s' "$(basename "$file")" | tr -c 'A-Za-z0-9_.-' '_')
unit="velia-run-$name"
remote="velia-run/$name"

"$here/copy.sh" "$file" "$remote" || exit 1
# True when the file sits in a folder named guest (vm/guest/), symlinks resolved.
in_guest_dir() {
    local dir
    dir=$(cd "$(dirname "$1")" && pwd -P) || return 1
    [ "$(basename "$dir")" = guest ]
}

# Scripts in vm/guest/ may call each other (prepare.sh runs the fixture), so ship them together.
if in_guest_dir "$file"; then
    for sibling in "$(dirname "$file")"/*.sh; do
        [ "$sibling" -ef "$file" ] || "$here/copy.sh" "$sibling" "velia-run/$(basename "$sibling")" || exit 1
    done
fi

setenv=" --setenv=VELIA_RUN_POLL=$poll"
for a in "${envs[@]+"${envs[@]}"}"; do
    setenv+=" $(printf '%q' "--setenv=$a")"
done
progargs=""
for a in "$@"; do
    progargs+=" $(printf '%q' "$a")"
done

# Start. The unit is not collected: systemd would unload it as soon as it ends
# and its exit status would be lost. RemainAfterExit keeps it readable.
ssh_vm "rm -f \"\$HOME/velia-run/$name.log\"; systemctl --user stop $unit 2>/dev/null; systemctl --user reset-failed $unit 2>/dev/null
systemd-run --user --quiet --unit=$unit --property=RemainAfterExit=yes --property=RuntimeMaxSec=$max_run --property=StandardOutput=file:\"\$HOME/velia-run/$name.log\" --property=StandardError=inherit --working-directory=\"\$HOME/velia-run\"$setenv \"\$HOME/$remote\"$progargs" || {
    echo "could not start $unit" >&2
    exit 1
}

deadline=$((SECONDS + max_run + 60))
status=""
while [ "$SECONDS" -lt "$deadline" ]; do
    sleep "$poll"
    if ! out=$(ssh_vm "systemctl --user show $unit -p LoadState -p ActiveState -p SubState -p Result -p ExecMainCode -p ExecMainStatus" 2>/dev/null); then
        continue # SSH is down, possibly because a tunnel took the default route
    fi
    get() { sed -n "s/^$1=//p" <<<"$out"; }
    load=$(get LoadState)
    active=$(get ActiveState)
    sub=$(get SubState)
    result=$(get Result)
    code=$(get ExecMainCode)
    st=$(get ExecMainStatus)
    if [ "$load" = "not-found" ]; then
        echo "unit $unit not found in the VM" >&2
        exit 1
    fi
    case "$active/$sub" in
        active/exited | failed/*)
            # ExecMainCode 1 means the process exited; anything else is a signal or a timeout.
            if [ "$code" = 1 ] && [ -n "$st" ]; then
                status=$st
            else
                status=1
            fi
            if [ "$result" != success ] && [ "$status" = 0 ]; then
                status=1
            fi
            break
            ;;
        inactive/*)
            echo "unit $unit ended in unexpected state $active/$sub" >&2
            status=1
            break
            ;;
    esac
done
if [ -z "$status" ]; then
    echo "timed out waiting for $unit" >&2
    status=1
fi

# The output goes to a file, not the journal: the last journal lines can arrive after the
# unit state changes and be missed. Fetch it; SSH may need a few tries right after a tunnel went down.
for _ in 1 2 3 4 5 6 7 8 9 10; do
    if ssh_vm "cat \"\$HOME/velia-run/$name.log\"; systemctl --user stop $unit; systemctl --user reset-failed $unit 2>/dev/null; true"; then
        break
    fi
    sleep 3
done
exit "$status"
