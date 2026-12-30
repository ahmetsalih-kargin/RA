#!/bin/bash

if [ $# -ne 4 ]; then
    echo "$0: Usage: ./analyses_all.sh [iid] [brand] [target address] [sql ip]"
    exit 1
fi

set -e
set -u

if [ -e ./firmae.config ]; then
    source ./firmae.config
elif [ -e ../firmae.config ]; then
    source ../firmae.config
else
    echo "Error: Could not find 'firmae.config'!"
    exit 1
fi

IID="${1}"
BRAND="${2}"
TARGET="${3}"
PSQL_IP="${4}"
WORK_DIR="$(get_scratch "${IID}")"
LOG_DIR="${WORK_DIR}/analysis_log"
EXPLOIT_DIR="$LOG_DIR/exploits"

# the image lock of run_mode.sh is not for the tools (Chrome runs hostile pages)
exec 9<&-

# FIRMAE_TIMEOUT_ANALYSIS_STEP: the longest time of one step in seconds, 0 = no
# limit. Read like the other FIRMAE_TIMEOUT_* (firmae/pipeline.py): at most a week,
# and anything but a plain number counts as not set.
STEP_LIMIT=14400
if [[ "${FIRMAE_TIMEOUT_ANALYSIS_STEP:-}" =~ ^[[:space:]]*0*([[:digit:]]{1,12})[[:space:]]*$ ]]; then
    STEP_LIMIT=${BASH_REMATCH[1]}
    if [ "$STEP_LIMIT" -gt 604800 ]; then STEP_LIMIT=604800; fi
elif [ -n "${FIRMAE_TIMEOUT_ANALYSIS_STEP:-}" ]; then
    echo "[!] FIRMAE_TIMEOUT_ANALYSIS_STEP is not a number of seconds, using ${STEP_LIMIT}"
fi
# SIGTERM first: fuzzer.py then writes down what it found and ends. (0: no limit)
LIMITED=(timeout --kill-after=60 "$STEP_LIMIT")

# What the tools send is for the guest: a proxy would take it out of here, past the
# rule of run_mode.sh that keeps it on the guest's interface.
unset http_proxy https_proxy all_proxy HTTP_PROXY HTTPS_PROXY ALL_PROXY

mkdir -p "$LOG_DIR"
mkdir -p "$EXPLOIT_DIR"

# One "<step> <exit code>" line per step; the `result` file is derived from them:
# "true" (every step succeeded), "partial" (some failed) or "false" (all failed).
rm -f "$LOG_DIR/result"
: > "$LOG_DIR/steps"
# seconds since boot; $SECONDS follows the wall clock, which can be set back
uptime_s() {
    local now
    read -r now _ < /proc/uptime
    echo "${now%%.*}"
}
record_step() {
    local status=$2
    # `timeout` returns 124, but 137 if it had to use SIGKILL
    if [ "$status" -eq 137 ] && [ "$STEP_LIMIT" -gt 0 ] && [ $(($(uptime_s) - STEP_START)) -ge "$STEP_LIMIT" ]; then
        status=124
    fi
    echo "$1 $status" >> "$LOG_DIR/steps"
    if [ "$status" -eq 124 ]; then
        echo "[!] step '$1' ran into its limit of ${STEP_LIMIT} s (FIRMAE_TIMEOUT_ANALYSIS_STEP)"
        # Processes that the signals to the step's process group did not reach. In
        # the PID namespace of run_mode.sh we are PID 1, and -1 is every process of
        # the analysis but us; anywhere else it would be every process of the host.
        if [ "$$" -eq 1 ]; then kill -KILL -1 2>/dev/null || true; fi
    elif [ "$status" -ne 0 ]; then
        echo "[!] step '$1' exited with status $status"
    fi
}
begin_step() {
    rc=0
    STEP_START=$(uptime_s)
}

sleep 10

echo '[*] FirmAE web server initializer'
echo "${BRAND}, ${TARGET}, ${IID}"
begin_step
if [ "${FIRMAE_CHROME_NO_SANDBOX:-}" = 1 ]; then
    echo "Refusing unsandboxed Chrome" >&2
    rc=1
elif [ "${EUID}" -eq 0 ] || [ -n "${FIRMAE_BROWSER_USER:-}" ]; then
    FIRMAE_BROWSER_USER=${FIRMAE_BROWSER_USER:-firmae-browser}
    # headless Chrome as an unprivileged user, sandbox on (SECURITY.md S11; browser_user.sh)
    source "$(dirname -- "$0")/browser_user.sh"
    trap browser_cleanup EXIT
    if browser_prepare "$FIRMAE_BROWSER_USER"; then
        browser_userns_warning
        # what a killed analysis left there; browser_prepare holds the lock of all runs
        find "${BROWSER_DIR%/*}" -mindepth 1 -maxdepth 1 -name 'run.*' ! -path "$BROWSER_DIR" \
            -exec rm -rf --one-file-system -- {} + || true
        BROWSER_LIMIT=("${LIMITED[@]}")
        STEP_START=$(uptime_s)       # browser_prepare may have waited for another run
        { time browser_as ./initializer.py "$BRAND" "$TARGET" > "$LOG_DIR/initializer_log" 2>&1 ; } 2> "$LOG_DIR/initializer_time" || rc=$?
    else
        rc=$?
    fi
    browser_cleanup
else
    { time "${LIMITED[@]}" ./initializer.py "$BRAND" "$TARGET" > "$LOG_DIR/initializer_log" 2>&1 ; } 2> "$LOG_DIR/initializer_time" || rc=$?
fi
record_step initializer "$rc"
begin_step
{ time "${LIMITED[@]}" ./nmap.sh "$IID" "$TARGET" > "$LOG_DIR/nmap_log" 2>&1 ; } 2> "$LOG_DIR/nmap_time" || rc=$?
record_step nmap "$rc"

echo '[*] fuzzer'
begin_step
{ time "${LIMITED[@]}" ./fuzzer/fuzzer.py ci "$BRAND" "$IID" "$TARGET" "$WORK_DIR" "$LOG_DIR" > "$LOG_DIR/fuzzer_log_ci" ; } 2> "$LOG_DIR/fuzzer_ci_time" || rc=$?
record_step fuzzer_ci "$rc"
begin_step
{ time "${LIMITED[@]}" ./fuzzer/fuzzer.py bof "$BRAND" "$IID" "$TARGET" "$WORK_DIR" "$LOG_DIR" > "$LOG_DIR/fuzzer_log_bof" ; } 2> "$LOG_DIR/fuzzer_bof_time" || rc=$?
record_step fuzzer_bof "$rc"

# TODO: re-run web server after fuzzer.
echo '[*] rsf'
begin_step
if [ -f routersploit/rsf.py ]; then
    # subshell: a failing cd/rsf must not stop the script or change its directory.
    # rsf writes routersploit.log to its working directory; the checkout is
    # read-only in Docker mode. It finds its modules next to rsf.py.
    RSF="$PWD/routersploit/rsf.py"
    (cd "$LOG_DIR" && "${LIMITED[@]}" timeout --preserve-status --signal SIGINT 600 "$RSF" "$TARGET" > "$LOG_DIR/rsf" 2>&1) || rc=$?
else
    echo "[!] routersploit/rsf.py not found (empty git submodule?), skipping rsf"
    echo "routersploit/rsf.py not found, rsf skipped" > "$LOG_DIR/rsf"
    rc=127
fi
record_step rsf "$rc"
echo '[*] analyzer finished'
if ! grep -qv ' 0$' "$LOG_DIR/steps"; then
    RESULT=true
elif grep -q ' 0$' "$LOG_DIR/steps"; then
    RESULT=partial
else
    RESULT=false
fi
# run_mode.sh publishes the result itself, if the emulation is still running then
echo "$RESULT" > "${FIRMAE_ANALYSIS_RESULT:-${LOG_DIR}/result}"
