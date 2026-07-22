#!/usr/bin/env bash

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

cd "$PROJECT_ROOT"

SERVER_BIN="./build/bin/bank_server"
CLIENT_BIN="./build/bin/bank_client"
INIT_BIN="./build/bin/init_data"
SERVER_LOG="test_server.log"
SERVER_PID=""
TEST_COUNT=0

fail() {
    echo "TEST FAILURE: $*" >&2
    if [ -f "$SERVER_LOG" ]; then
        echo "--- server log ---" >&2
        tail -n 80 "$SERVER_LOG" >&2 || true
    fi
    exit 1
}

pass() {
    TEST_COUNT=$((TEST_COUNT + 1))
    echo "ok $TEST_COUNT - $1"
}

cleanup() {
    if [ -n "${SERVER_PID:-}" ] && kill -0 "$SERVER_PID" 2>/dev/null; then
        kill -TERM "$SERVER_PID" 2>/dev/null || true
        wait "$SERVER_PID" 2>/dev/null || true
    fi
    SERVER_PID=""
    rm -f /tmp/smbs_public_fifo /tmp/smbs_client_*.fifo
}

trap cleanup EXIT INT TERM

start_server() {
    rm -f /tmp/smbs_public_fifo /tmp/smbs_client_*.fifo
    : > "$SERVER_LOG"
    "$SERVER_BIN" >> "$SERVER_LOG" 2>&1 &
    SERVER_PID=$!

    for _ in $(seq 1 100); do
        if [ -p /tmp/smbs_public_fifo ]; then
            break
        fi
        if ! kill -0 "$SERVER_PID" 2>/dev/null; then
            fail "server exited during startup"
        fi
        sleep 0.05
    done

    [ -p /tmp/smbs_public_fifo ] || fail "server did not create its public FIFO"
}

stop_server() {
    [ -n "${SERVER_PID:-}" ] || return 0
    kill -TERM "$SERVER_PID"
    wait "$SERVER_PID" || fail "server did not shut down cleanly"
    SERVER_PID=""
    [ ! -e /tmp/smbs_public_fifo ] || fail "server left its public FIFO behind"
}

expect_success() {
    expected="$1"
    shift
    if ! output="$($CLIENT_BIN "$@" 2>&1)"; then
        fail "client command unexpectedly failed: $*; output: $output"
    fi
    case "$output" in
        *"$expected"*) ;;
        *) fail "expected '$expected' from: $*; output: $output" ;;
    esac
}

expect_failure() {
    expected="$1"
    shift
    if output="$($CLIENT_BIN "$@" 2>&1)"; then
        fail "client command unexpectedly succeeded: $*; output: $output"
    fi
    case "$output" in
        *"$expected"*) ;;
        *) fail "expected failure containing '$expected' from: $*; output: $output" ;;
    esac
}

run_parallel_successes() {
    count="$1"
    shift
    pids=""

    for i in $(seq 1 "$count"); do
        "$CLIENT_BIN" "$@" > "build/test-client-$i.log" 2>&1 &
        pids="$pids $!"
    done

    i=0
    for pid in $pids; do
        i=$((i + 1))
        if ! wait "$pid"; then
            fail "parallel client $i failed: $(cat "build/test-client-$i.log")"
        fi
    done
    rm -f build/test-client-*.log
}

echo "1..12"

"$INIT_BIN" >/dev/null
[ -s data/master.key ] || fail "master key was not created"
[ "$(wc -c < data/master.key | tr -d ' ')" = "32" ] || fail "master key is not 32 bytes"
[ "$(grep -c '^[^:]*:[0-9a-f]\{32\}:[0-9a-f]\{64\}:[0-9]\+$' data/users.auth)" = "5" ] ||
    fail "authentication database format is invalid"
if grep -qE 'alice123|bob123|charlie123|diana123|eric123' data/users.auth; then
    fail "plaintext demo password found in authentication database"
fi
if grep -aFq '1000.00' data/accounts/*.acct; then
    fail "plaintext balance found in encrypted account storage"
fi
pass "initialization creates bounded encrypted state without plaintext passwords"

start_server
expect_failure "Login failed" --user alice --pass wrong-password --op balance
expect_success "Balance for account 1001: 1000.00" --user alice --pass alice123 --op balance
pass "authentication accepts valid credentials and rejects invalid credentials"

expect_failure "Invalid amount" --user alice --pass alice123 --op deposit --amount 0
expect_failure "Invalid amount" --user alice --pass alice123 --op deposit --amount -1
expect_failure "Invalid amount" --user alice --pass alice123 --op deposit --amount nan
expect_failure "Invalid amount" --user alice --pass alice123 --op deposit --amount 1.001
expect_failure "Invalid amount" --user alice --pass alice123 --op deposit --amount 1000000.01
pass "client rejects invalid, non-finite, fractional-cent, and oversized amounts"

expect_success "Deposit successful. New balance: 1012.34" --user alice --pass alice123 --op deposit --amount 12.34
expect_success "Withdrawal successful. New balance: 1002.34" --user alice --pass alice123 --op withdraw --amount 10
expect_failure "insufficient funds" --user alice --pass alice123 --op withdraw --amount 1000000
expect_success "Balance for account 1001: 1002.34" --user alice --pass alice123 --op balance
pass "deposit, withdrawal, persistence, and insufficient-funds checks work"

expect_failure "cannot transfer to the same account" --user alice --pass alice123 --op transfer --to 1001 --amount 1
expect_failure "target account 9999 does not exist" --user alice --pass alice123 --op transfer --to 9999 --amount 1
expect_success "Transfer successful. Source balance: 952.34, target balance: 1050.00" \
    --user alice --pass alice123 --op transfer --to 1002 --amount 50
pass "transfers validate targets and update both accounts"

stop_server
start_server
expect_success "Balance for account 1001: 952.34" --user alice --pass alice123 --op balance
expect_success "Balance for account 1002: 1050.00" --user bob --pass bob123 --op balance
pass "encrypted balances survive a clean server restart"

stop_server
"$INIT_BIN" >/dev/null
start_server
run_parallel_successes 40 --user charlie --pass charlie123 --op deposit --amount 1
expect_success "Balance for account 1003: 1040.00" --user charlie --pass charlie123 --op balance
run_parallel_successes 40 --user charlie --pass charlie123 --op withdraw --amount 1
expect_success "Balance for account 1003: 1000.00" --user charlie --pass charlie123 --op balance
pass "same-account concurrent updates do not lose data"

successes=0
failures=0
pids=""
for i in 1 2; do
    "$CLIENT_BIN" --user alice --pass alice123 --op withdraw --amount 700 \
        > "build/test-overdraw-$i.log" 2>&1 &
    pids="$pids $!"
done
i=0
for pid in $pids; do
    i=$((i + 1))
    if wait "$pid"; then
        successes=$((successes + 1))
    else
        failures=$((failures + 1))
        grep -q "insufficient funds" "build/test-overdraw-$i.log" ||
            fail "concurrent withdrawal failed for an unexpected reason"
    fi
done
[ "$successes" = "1" ] && [ "$failures" = "1" ] ||
    fail "expected one successful and one rejected concurrent withdrawal"
expect_success "Balance for account 1001: 300.00" --user alice --pass alice123 --op balance
rm -f build/test-overdraw-*.log
pass "concurrent overdrafts are atomic"

pids=""
for i in $(seq 1 20); do
    "$CLIENT_BIN" --user alice --pass alice123 --op transfer --to 1002 --amount 1 \
        > "build/test-transfer-a-$i.log" 2>&1 &
    pids="$pids $!"
    "$CLIENT_BIN" --user bob --pass bob123 --op transfer --to 1001 --amount 1 \
        > "build/test-transfer-b-$i.log" 2>&1 &
    pids="$pids $!"
done
for pid in $pids; do
    wait "$pid" || fail "opposite-direction concurrent transfer failed"
done
expect_success "Balance for account 1001: 300.00" --user alice --pass alice123 --op balance
expect_success "Balance for account 1002: 1000.00" --user bob --pass bob123 --op balance
rm -f build/test-transfer-*.log
pass "opposite-direction transfers complete without deadlock or balance drift"

cp data/accounts/1004.acct build/1004.acct.backup
: > data/accounts/1004.acct
expect_failure "encrypted account file has invalid size" --user diana --pass diana123 --op balance
mv build/1004.acct.backup data/accounts/1004.acct
expect_success "Balance for account 1004: 1000.00" --user diana --pass diana123 --op balance
pass "corrupted account data is rejected without crashing the server"

stop_server
pass "SIGTERM shutdown is clean and removes the public FIFO"

if "$CLIENT_BIN" --user alice --pass alice123 --op balance > build/test-no-server.log 2>&1; then
    fail "client succeeded while the server was stopped"
fi
grep -q "Server is not running" build/test-no-server.log || fail "client did not explain missing server"
rm -f build/test-no-server.log
pass "client fails promptly when the server is unavailable"

echo "All $TEST_COUNT automated tests passed."
