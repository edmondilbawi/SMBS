#!/usr/bin/env bash

#
# SMBS demo helper.
#
# We added this script for one practical reason: testing concurrency manually
# means opening several terminals and running the five demo users at the same
# time. That is slow and easy to mistype, so this file does the same thing for
# us by starting client commands in the background.
#
# The script still uses the real program flow. It starts the server, runs the
# real bank_client executable for Alice, Bob, Charlie, Diana, and Eric, waits
# for those background clients to finish, then prints the final balances.
#
# A few users run extra operations so the demo can show the two important
# concurrency cases:
#   1. two Alice withdrawals testing race-condition protection
#   2. Alice/Bob transfers in opposite directions testing deadlock prevention
#
# Output order can change from one run to another. That is normal because the
# clients are running in the background and Linux decides when each one gets CPU
# time. The final balances are the part that should stay consistent.
#

set -u

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

cd "$PROJECT_ROOT"

SERVER_PID=""

# Linux builds use extensionless executables. Some Windows-like shells create
# .exe files, so use those only when they actually exist.
BANK_SERVER_BIN="./build/bin/bank_server"
BANK_CLIENT_BIN="./build/bin/bank_client"
INIT_DATA_BIN="./build/bin/init_data"

if [ -x "./build/bin/bank_server.exe" ]; then
    BANK_SERVER_BIN="./build/bin/bank_server.exe"
fi
if [ -x "./build/bin/bank_client.exe" ]; then
    BANK_CLIENT_BIN="./build/bin/bank_client.exe"
fi
if [ -x "./build/bin/init_data.exe" ]; then
    INIT_DATA_BIN="./build/bin/init_data.exe"
fi

cleanup() {
    #
    # Stop the server and remove FIFO files left in /tmp.
    # The SIGKILL fallback is only here so a failed demo does not leave the
    # server running in the background.
    #
    if [ -n "${SERVER_PID:-}" ] && kill -0 "$SERVER_PID" 2>/dev/null; then
        (
            sleep 1
            if kill -0 "$SERVER_PID" 2>/dev/null; then
                state="$(ps -o stat= -p "$SERVER_PID" 2>/dev/null | tr -d ' ')"
                case "$state" in
                    ""|Z*) exit 0 ;;
                esac
                echo "Server did not stop after SIGTERM; sending SIGKILL."
                kill -KILL "$SERVER_PID" 2>/dev/null || true
            fi
        ) &
        killer_pid="$!"
        kill -TERM "$SERVER_PID" 2>/dev/null || true
        wait "$SERVER_PID" 2>/dev/null || true
        kill "$killer_pid" 2>/dev/null || true
        wait "$killer_pid" 2>/dev/null || true
    fi
    SERVER_PID=""
    rm -f /tmp/smbs_public_fifo /tmp/smbs_client_*.fifo
}

# Clean up on normal exit, Ctrl+C, or SIGTERM so the next run starts fresh.
trap cleanup EXIT INT TERM

echo "== SMBS demo: initialize encrypted data =="

# Remove old FIFOs, then recreate the demo users and encrypted account files:
#   data/users.auth      salted SHA-256 password records
#   data/master.key      random 32-byte AES key
#   data/accounts/*.acct AES-encrypted starting balances
rm -f /tmp/smbs_public_fifo /tmp/smbs_client_*.fifo
"$INIT_DATA_BIN"

echo
echo "== Starting server =="

# Start the server in the background. Its output goes to a log so we can show
# lock activity after the client operations finish.
"$BANK_SERVER_BIN" > demo_server.log 2>&1 &
SERVER_PID=$!

# Wait until the server creates the public FIFO. That means clients can start
# sending requests.
i=0
while [ "$i" -lt 50 ]; do
    if [ -p /tmp/smbs_public_fifo ]; then
        break
    fi
    sleep 0.1
    i=$((i + 1))
done

if [ ! -p /tmp/smbs_public_fifo ]; then
    echo "Server did not create /tmp/smbs_public_fifo in time. Log:"
    cat demo_server.log
    exit 1
fi

if ! kill -0 "$SERVER_PID" 2>/dev/null; then
    echo "Server failed to start. Log:"
    cat demo_server.log
    exit 1
fi

echo "Server PID: $SERVER_PID"

run_client() {
    #
    # Run one client command in the background and remember its PID.
    # This is the part that replaces opening another terminal by hand.
    #
    label="$1"
    shift
    (
        echo
        echo "-- $label --"
        "$@" || true
    ) &
    PIDS+=("$!")
}

echo
echo "== Concurrent operations =="
PIDS=()

# Alice starts with 1000.00. These two withdrawals run at the same time. Only
# one should succeed because the account mutex protects the balance update.
run_client "alice withdraw 700 #1" "$BANK_CLIENT_BIN" --user alice --pass alice123 --op withdraw --amount 700
run_client "alice withdraw 700 #2 (one should fail safely)" "$BANK_CLIENT_BIN" --user alice --pass alice123 --op withdraw --amount 700

# These two transfers use the same accounts in opposite directions. The server
# should avoid deadlock by always locking the lower account ID first.
run_client "alice transfers 100 to bob" "$BANK_CLIENT_BIN" --user alice --pass alice123 --op transfer --to 1002 --amount 100
run_client "bob transfers 100 to alice" "$BANK_CLIENT_BIN" --user bob --pass bob123 --op transfer --to 1001 --amount 100

# These are the other demo users. They run at the same time too, which is what
# we would otherwise need more terminals to test manually.
run_client "charlie deposits 250" "$BANK_CLIENT_BIN" --user charlie --pass charlie123 --op deposit --amount 250
run_client "diana withdraws 120" "$BANK_CLIENT_BIN" --user diana --pass diana123 --op withdraw --amount 120
run_client "eric checks balance" "$BANK_CLIENT_BIN" --user eric --pass eric123 --op balance

# Wait for every background client before checking the final state.
for pid in "${PIDS[@]}"; do
    wait "$pid" 2>/dev/null || true
done

echo
echo "== Final balances =="

# These checks run after the concurrent work. Expected final balances:
#   Alice   300.00
#   Bob     1000.00
#   Charlie 1250.00
#   Diana   880.00
#   Eric    1000.00
"$BANK_CLIENT_BIN" --user alice --pass alice123 --op balance || true
"$BANK_CLIENT_BIN" --user bob --pass bob123 --op balance || true
"$BANK_CLIENT_BIN" --user charlie --pass charlie123 --op balance || true
"$BANK_CLIENT_BIN" --user diana --pass diana123 --op balance || true
"$BANK_CLIENT_BIN" --user eric --pass eric123 --op balance || true

echo
echo "== Encrypted account file sample =="
echo "data/accounts/1001.acct does not contain readable plaintext balance data:"

# Show that the stored account file is encrypted and does not contain a readable
# balance like 300.00 or 1000.00.
if command -v xxd >/dev/null 2>&1; then
    xxd -l 96 data/accounts/1001.acct
else
    od -An -tx1 -N96 data/accounts/1001.acct
fi

echo
echo "== Server log excerpt showing locks and transfer ordering =="

# The server log is useful during presentation because it shows:
#   [lock] and [unlock] lines for mutual exclusion
#   [transfer] lines showing the account lock order
#   [auth] and [op] lines showing authenticated operation dispatch
grep -E "lock|transfer|shutdown|auth|op" demo_server.log | tail -n 80 || true

echo
echo "== Stopping server =="

# Call cleanup here so the demo output clearly shows when the server stops.
# The EXIT trap may call it again, which is harmless after SERVER_PID is cleared.
cleanup
echo "Demo complete."
