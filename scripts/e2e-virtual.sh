#!/usr/bin/env bash
# End-to-end virtual-adapter transfer harness for Kalo on Linux.
#
# This is an opt-in check for a disposable Linux environment with kernel HCI
# virtual-adapter support. It creates two virtual controllers, starts a
# private D-Bus/BlueZ/obexd stack, runs a Kalo CLI receiver and sender with
# isolated configuration, and verifies one OPP transfer byte for byte.
#
# Requirements:
#   - Linux, root privileges, /dev/vhci and the hci_vhci kernel module
#   - btvirt from BlueZ test tools (Ubuntu: bluez-test-tools; Arch: bluez-utils)
#   - bluetoothd, obexd, dbus-daemon, busctl, timeout
#   - No host Bluetooth adapters and no running host bluetoothd/obexd, so the
#     harness cannot disturb a real adapter or another user's Bluetooth setup
#   - A mount namespace so the private bluetoothd gets an empty
#     /var/lib/bluetooth instead of the host's Bluetooth storage
#
# It refuses to run when those conditions are not met: exit code 77 means
# skipped/unsupported, 1 means a test failure, 2 means invalid invocation.
# Typical use:
#   cargo build --locked
#   sudo KALO_BIN="$PWD/target/debug/kalo" scripts/e2e-virtual.sh
#
# The script never stops host services or changes host adapters/storage.

set -Eeuo pipefail

ROOT="$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
BIN="${KALO_BIN:-$ROOT/target/debug/kalo}"
TIMEOUT_SECS="${KALO_E2E_TIMEOUT:-120}"

skip() {
    printf 'SKIP: %s\n' "$*" >&2
    exit 77
}

fail() {
    printf 'FAIL: %s\n' "$*" >&2
    exit 1
}

if [[ "${KALO_E2E_IN_MOUNTNS:-0}" != "1" ]]; then
    [[ "$(uname -s)" == "Linux" ]] || skip "this harness requires Linux"
    [[ "$(id -u)" -eq 0 ]] || skip "run as root (needs /dev/vhci, D-Bus and a mount namespace)"
    [[ -x "$BIN" ]] || {
        printf 'error: Kalo binary not found or not executable: %s\n' "$BIN" >&2
        printf "build it first with 'cargo build --locked' or set KALO_BIN\n" >&2
        exit 2
    }
    [[ -c /dev/vhci ]] || skip "/dev/vhci is unavailable (load hci_vhci or use a kernel with it)"
    command -v unshare >/dev/null 2>&1 || skip "unshare is unavailable"
    unshare --mount --propagation private true 2>/dev/null \
        || skip "a private mount namespace is unavailable"
    export KALO_E2E_IN_MOUNTNS=1
    exec unshare --mount --propagation private "$0" "$@"
fi

WORK=""
PIDS=()
RECEIVER_PID=""

cleanup() {
    local status=$?
    trap - EXIT INT TERM
    set +e
    if [[ -n "$RECEIVER_PID" ]]; then
        kill "$RECEIVER_PID" 2>/dev/null
    fi
    for ((i = ${#PIDS[@]} - 1; i >= 0; i--)); do
        kill "${PIDS[i]}" 2>/dev/null
    done
    wait 2>/dev/null
    if ((status != 0 && status != 77 && status != 2)); then
        for log in "$WORK"/*.log; do
            [[ -f "$log" ]] || continue
            printf '%s\n' "--- $(basename "$log") ---" >&2
            tail -40 "$log" >&2
        done
    fi
    umount /var/lib/bluetooth 2>/dev/null
    if [[ -n "$WORK" && -d "$WORK" ]]; then
        rm -rf "$WORK"
    fi
    exit "$status"
}

trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

require_command() {
    command -v "$1" >/dev/null 2>&1 || skip "required command not found: $1"
}

find_daemon() {
    local override=$1
    shift
    if [[ -n ${!override:-} ]]; then
        printf '%s\n' "${!override}"
        return 0
    fi
    local name=$1
    shift
    if command -v "$name" >/dev/null 2>&1; then
        command -v "$name"
        return 0
    fi
    local path
    for path in "$@"; do
        if [[ -x "$path" ]]; then
            printf '%s\n' "$path"
            return 0
        fi
    done
    return 1
}

[[ -d /var/lib/bluetooth ]] || skip "/var/lib/bluetooth is missing (BlueZ storage directory required)"
require_command dbus-daemon
require_command busctl
require_command timeout
require_command pgrep
require_command mount
require_command umount
require_command mktemp
require_command find
require_command grep
require_command sed
require_command cmp
require_command tail

BTVIRT="${KALO_E2E_BTVIRT:-btvirt}"
if ! command -v "$BTVIRT" >/dev/null 2>&1 && [[ ! -x "$BTVIRT" ]]; then
    skip "btvirt not found (install bluez-test-tools/bluez-utils or set KALO_E2E_BTVIRT)"
fi
BLUETOOTH="$(find_daemon KALO_BLUETOOTHD bluetoothd /usr/libexec/bluetooth/bluetoothd /usr/lib/bluetooth/bluetoothd)" \
    || skip "bluetoothd not found (set KALO_BLUETOOTHD)"
OBEXD="$(find_daemon KALO_OBEXD obexd /usr/libexec/bluetooth/obexd /usr/lib/bluetooth/obexd)" \
    || skip "obexd not found (set KALO_OBEXD)"

for existing in /sys/class/bluetooth/hci[0-9]*; do
    if [[ -e "$existing" ]]; then
        skip "host Bluetooth adapter present ($existing); run on a dedicated environment with no host adapters"
    fi
done
if pgrep -x bluetoothd >/dev/null 2>&1 || pgrep -x obexd >/dev/null 2>&1; then
    skip "host bluetoothd or obexd is running; stop it or use a dedicated environment (the harness never stops host services)"
fi

WORK="$(mktemp -d "${TMPDIR:-/tmp}/kalo-e2e.XXXXXX")"
mkdir -p "$WORK/bluez-storage" "$WORK/obexd-root" "$WORK/obexd-cache" \
    "$WORK/obexd-home" "$WORK/bluetoothd-home" "$WORK/bluetoothd-cache" \
    "$WORK/btvirt-home"
if ! mount --bind "$WORK/bluez-storage" /var/lib/bluetooth; then
    skip "could not isolate /var/lib/bluetooth in a private mount namespace"
fi

SYS_SOCK="$WORK/system.sock"
SESSION_SOCK="$WORK/session.sock"
SYS_ADDR="unix:path=$SYS_SOCK"
SESSION_ADDR="unix:path=$SESSION_SOCK"

start_bus() {
    local name=$1
    local socket=$WORK/$name.sock
    dbus-daemon --session --nofork --nopidfile --address="unix:path=$socket" \
        >"$WORK/$name-dbus.log" 2>&1 &
    local pid=$!
    PIDS+=("$pid")
    local deadline=$((SECONDS + 10))
    while [[ ! -S "$socket" ]]; do
        kill -0 "$pid" 2>/dev/null || fail "dbus-daemon ($name) exited during startup"
        if ((SECONDS >= deadline)); then
            fail "timed out starting the private $name D-Bus daemon"
        fi
        sleep 0.1
    done
}

retry() {
    local seconds=$1
    shift
    local deadline=$((SECONDS + seconds))
    while ! "$@"; do
        if ((SECONDS >= deadline)); then
            return 1
        fi
        sleep 0.2
    done
}

bus_owned() {
    local address=$1
    local name=$2
    busctl --address="$address" call \
        org.freedesktop.DBus /org/freedesktop/DBus \
        org.freedesktop.DBus NameHasOwner s "$name" 2>/dev/null | grep -q 'b true'
}

two_hci_devices() {
    local found=0
    local path
    for path in /sys/class/bluetooth/hci[0-9]*; do
        [[ -e "$path" ]] && found=$((found + 1))
    done
    ((found >= 2))
}

list_adapters() {
    busctl --address="$SYS_ADDR" --no-pager tree org.bluez 2>/dev/null \
        | grep -o '/org/bluez/hci[0-9]*' | sort -u | sort -V
}

two_adapters() {
    [[ "$(list_adapters | wc -l)" -ge 2 ]]
}

adapter_prop() {
    busctl --address="$SYS_ADDR" get-property org.bluez "$1" org.bluez.Adapter1 "$2" 2>/dev/null
}

adapter_address() {
    local raw
    raw="$(adapter_prop "$1" Address)" || return 1
    raw="${raw#s \"}"
    raw="${raw%\"}"
    printf '%s\n' "${raw^^}"
}

set_adapter_property() {
    local path=$1
    local property=$2
    local value=$3
    busctl --address="$SYS_ADDR" set-property org.bluez "$path" \
        org.bluez.Adapter1 "$property" b "$value" >/dev/null 2>&1
}

start_bus system
start_bus session

HOME="$WORK/bluetoothd-home" \
XDG_CACHE_HOME="$WORK/bluetoothd-cache" \
DBUS_SYSTEM_BUS_ADDRESS="$SYS_ADDR" \
DBUS_SESSION_BUS_ADDRESS="$SESSION_ADDR" \
"$BLUETOOTH" -n >"$WORK/bluetoothd.log" 2>&1 &
PIDS+=("$!")
retry 10 bus_owned "$SYS_ADDR" org.bluez || fail "bluetoothd did not register org.bluez on the private system bus"

HOME="$WORK/obexd-home" \
XDG_CACHE_HOME="$WORK/obexd-cache" \
DBUS_SYSTEM_BUS_ADDRESS="$SYS_ADDR" \
DBUS_SESSION_BUS_ADDRESS="$SESSION_ADDR" \
"$OBEXD" -n -r "$WORK/obexd-root" >"$WORK/obexd.log" 2>&1 &
PIDS+=("$!")
retry 10 bus_owned "$SESSION_ADDR" org.bluez.obex || fail "obexd did not register org.bluez.obex on the private session bus"

HOME="$WORK/btvirt-home" "$BTVIRT" -l2 >"$WORK/btvirt.log" 2>&1 &
PIDS+=("$!")
retry 10 two_hci_devices || fail "btvirt did not create two virtual HCI controllers"
retry 15 two_adapters || fail "BlueZ did not expose two adapters"
mapfile -t ADAPTERS < <(list_adapters)
SENDER_ADAPTER="${ADAPTERS[0]}"
RECEIVER_ADAPTER="${ADAPTERS[1]}"

for _ in 1 2 3 4 5; do
    set_adapter_property "$SENDER_ADAPTER" Powered true && break
    sleep 0.2
done
adapter_prop "$SENDER_ADAPTER" Powered | grep -q 'b true' \
    || fail "could not power the sender adapter"
for _ in 1 2 3 4 5; do
    set_adapter_property "$RECEIVER_ADAPTER" Powered true && break
    sleep 0.2
done
adapter_prop "$RECEIVER_ADAPTER" Powered | grep -q 'b true' \
    || fail "could not power the receiver adapter"
set_adapter_property "$SENDER_ADAPTER" Pairable true || true
set_adapter_property "$SENDER_ADAPTER" Discoverable true || true
set_adapter_property "$RECEIVER_ADAPTER" Pairable true || true
set_adapter_property "$RECEIVER_ADAPTER" Connectable true || true
set_adapter_property "$RECEIVER_ADAPTER" Discoverable true || true

SENDER_ADDR="$(adapter_address "$SENDER_ADAPTER" || true)"
RECEIVER_ADDR="$(adapter_address "$RECEIVER_ADAPTER" || true)"
[[ "$SENDER_ADDR" =~ ^([0-9A-F]{2}:){5}[0-9A-F]{2}$ ]] \
    || fail "could not read the sender adapter address"
[[ "$RECEIVER_ADDR" =~ ^([0-9A-F]{2}:){5}[0-9A-F]{2}$ ]] \
    || fail "could not read the receiver adapter address"
[[ "$SENDER_ADDR" != "$RECEIVER_ADDR" ]] || fail "virtual adapters have identical addresses"

RECV_HOME="$WORK/receiver-home"
RECV_CONFIG="$WORK/receiver-config"
RECV_CACHE="$WORK/receiver-cache"
mkdir -p "$RECV_HOME/Downloads" "$RECV_CONFIG/kalo" "$RECV_CACHE"
printf 'XDG_DOWNLOAD_DIR="%s"\n' "$RECV_HOME/Downloads" >"$RECV_CONFIG/user-dirs.dirs"
printf '{"policy":"ask","devices":{"%s":{"name":"virtual-sender","decision":"allow"}}}\n' \
    "$SENDER_ADDR" >"$RECV_CONFIG/kalo/trust.json"
chmod 600 "$RECV_CONFIG/kalo/trust.json"

HOME="$RECV_HOME" \
XDG_CONFIG_HOME="$RECV_CONFIG" \
XDG_CACHE_HOME="$RECV_CACHE" \
DBUS_SYSTEM_BUS_ADDRESS="$SYS_ADDR" \
DBUS_SESSION_BUS_ADDRESS="$SESSION_ADDR" \
"$BIN" receive >"$WORK/receiver.log" 2>&1 &
RECEIVER_PID=$!
PIDS+=("$RECEIVER_PID")

receiver_ready() {
    grep -q 'ReceiverState(Active)' "$WORK/receiver.log" 2>/dev/null \
        || grep -q 'Receiver ready' "$WORK/receiver.log" 2>/dev/null
}
retry 15 receiver_ready || fail "Kalo receiver did not become ready"

INPUT="$WORK/input/kalo-e2e-virtual.txt"
mkdir -p "$WORK/input"
printf 'Kalo virtual adapter end-to-end transfer\n' >"$INPUT"

SEND_HOME="$WORK/sender-home"
SEND_CONFIG="$WORK/sender-config"
SEND_CACHE="$WORK/sender-cache"
mkdir -p "$SEND_HOME/Downloads" "$SEND_CONFIG" "$SEND_CACHE"

set +e
HOME="$SEND_HOME" \
XDG_CONFIG_HOME="$SEND_CONFIG" \
XDG_CACHE_HOME="$SEND_CACHE" \
DBUS_SYSTEM_BUS_ADDRESS="$SYS_ADDR" \
DBUS_SESSION_BUS_ADDRESS="$SESSION_ADDR" \
timeout --signal=TERM --kill-after=5 "${TIMEOUT_SECS}s" \
    "$BIN" send "$RECEIVER_ADDR" "$INPUT" >"$WORK/sender.log" 2>&1
sender_status=$?
set -e
((sender_status == 0)) || fail "Kalo sender exited with status $sender_status"

SAVED=""
find_saved() {
    SAVED="$(find "$RECV_HOME/Downloads" -type f -name 'kalo-e2e-virtual.txt' -print -quit 2>/dev/null)"
    [[ -n "$SAVED" ]]
}
retry 20 find_saved || fail "Kalo receiver did not save the transferred file"
cmp -s "$INPUT" "$SAVED" || fail "saved file differs from the sent file"
saved_count="$(find "$RECV_HOME/Downloads" -type f -print 2>/dev/null | wc -l)"
[[ "$saved_count" -eq 1 ]] || fail "expected exactly one saved file, found $saved_count"

printf 'PASS: %s -> %s saved %s bytes (%s)\n' \
    "$SENDER_ADDR" "$RECEIVER_ADDR" "$(wc -c <"$SAVED")" "$SAVED"
exit 0
