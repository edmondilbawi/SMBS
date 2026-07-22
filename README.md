# Secure Multi-threaded Banking System (SMBS)

SMBS is an operating systems project written in C. It simulates a small banking system with one server and multiple clients.

The main goal is to keep banking operations correct and secure when many clients run at the same time. Clients can check balance, deposit, withdraw, and transfer money. The server handles the requests concurrently, protects shared account files with mutexes, authenticates users, stores passwords as salted SHA-256 hashes, and stores account balances encrypted on disk.

This project is used to demonstrate IPC, threads, synchronization, deadlock prevention, authentication, and encryption at rest.

## Requirements

The project is intended to run on Linux or WSL/Linux.

Install the required tools:

```sh
sudo apt-get update
sudo apt-get install build-essential libssl-dev
```

The Makefile keeps strict compiler checks enabled:

```sh
-Wall -Wextra -Werror -pedantic -std=c11
```

## Project Layout

- `src/`: C source files.
- `headers/`: shared header files, protocol definitions, and path constants.
- `scripts/`: demo and automation scripts.
- `build/`: generated object files and executables created by `make`.
- `data/`: generated runtime state created by `make init` or `make demo`.

## How To Build And Initialize

```sh
make clean
make
make init
make test
```

`make init` creates the demo data:

- `data/users.auth`
- `data/master.key`
- encrypted account files in `data/accounts/`

Default users:

| User | Password | Account ID | Starting Balance |
|---|---|---:|---:|
| alice | alice123 | 1001 | 1000.00 |
| bob | bob123 | 1002 | 1000.00 |
| charlie | charlie123 | 1003 | 1000.00 |
| diana | diana123 | 1004 | 1000.00 |
| eric | eric123 | 1005 | 1000.00 |

`make test` runs automated authentication, validation, transaction,
persistence, corruption-handling, concurrency, deadlock-prevention, and clean
shutdown checks. It exits with a nonzero status if any expectation fails.

## How To Run The Demo

Run these commands from the project folder:

```sh
make clean
make
make init
make demo
```

The demo starts the server, launches multiple clients at the same time, prints the final balances, shows a sample encrypted account file, and then stops the server.

Expected final balances:

| User | Account ID | Final Balance |
|---|---:|---:|
| Alice | 1001 | 300.00 |
| Bob | 1002 | 1000.00 |
| Charlie | 1003 | 1250.00 |
| Diana | 1004 | 880.00 |
| Eric | 1005 | 1000.00 |

The order of client output can change because the clients run concurrently. The important result is that the final balances stay correct.

## What The Demo Proves

The demo shows that:

- multiple clients can run at the same time
- the server creates a worker thread per request
- race conditions are prevented with account mutexes
- withdrawals are atomic
- opposite-direction transfers do not deadlock
- account files are encrypted and do not show readable balances directly

## Client-Server Communication

The server creates one public FIFO:

```text
/tmp/smbs_public_fifo
```

All clients send their requests through this public FIFO.

Each client also creates its own private FIFO:

```text
/tmp/smbs_client_<pid>.fifo
```

The client puts its private FIFO path inside the request. The server uses that path to send the response back to the correct client. This prevents responses from different clients being mixed together.

## Fixed-Size Requests And Responses

The system does not send random strings through the pipes. It uses fixed-size request and response structures.

This makes the communication easier to validate because the server knows exactly what a complete request should look like. It also avoids parsing loose text commands from the FIFO.

## Multi-threading

The server reads requests from the public FIFO. For each valid request, it creates one worker thread.

That means the design is a worker thread per request. It is not a persistent thread per client connection.

Worker threads allow multiple clients to be handled at the same time. Shared account data is still protected by mutexes, so concurrency does not corrupt balances.

## Race Conditions

A race condition happens when two threads access and modify the same data at the same time.

Example:

```text
Alice has 1000.
Client 1 tries to withdraw 700.
Client 2 tries to withdraw 700 at the same time.
```

Without synchronization, both threads might read 1000 before either one saves the new balance. Both withdrawals might incorrectly succeed.

With a mutex, only one withdrawal can use Alice's account at a time. The first withdrawal succeeds and updates the balance to 300. The second withdrawal then sees 300 and fails safely because there is not enough money.

## Critical Section

The critical section is the protected part of the code where account data is accessed.

In this project, the protected account operation includes:

1. decrypting the account file
2. reading the balance
3. validating the transaction
4. modifying the balance
5. encrypting the updated balance
6. saving it back to disk

The mutex protects the full sequence, not just the final write.

## Per-Account Mutexes

SMBS uses one mutex per account.

This is better than one global mutex because two different accounts can still be used at the same time. For example, Charlie's deposit can run while Diana's withdrawal runs.

If two operations use the same account, they must wait for each other. That is what prevents lost updates and incorrect balances.

## Atomic Transactions

A withdrawal or transfer must happen completely or not happen at all.

For a withdrawal, the balance check and the balance update are protected together. A thread cannot check that money exists and then be interrupted by another withdrawal before saving.

For a transfer, the server locks both account mutexes, checks the source balance, updates both balances, and saves them while the locks are still held.

## Deadlock Prevention

Transfers are more risky than deposits and withdrawals because they need two account locks.

Deadlock example:

```text
Thread A transfers from Alice to Bob.
Thread A locks Alice and waits for Bob.

Thread B transfers from Bob to Alice.
Thread B locks Bob and waits for Alice.
```

Both threads are waiting forever.

SMBS prevents this by always locking accounts in the same order:

```text
Lock the lower account ID first.
Then lock the higher account ID.
Unlock in reverse order.
```

So a transfer from Alice to Bob and a transfer from Bob to Alice both lock account `1001` first and account `1002` second. This prevents circular wait.

## Authentication

The server authenticates the user before performing any banking operation.

If the username or password is wrong, the request is rejected. The client cannot choose another source account by changing the request because the server uses the account ID connected to the authenticated user.

## Password Hashing

Passwords are not stored as plaintext.

`data/users.auth` stores:

```text
username:salt_hex:sha256_hash_hex:account_id
```

A salt is a random value added to the password before hashing. This means two users with the same password should still have different stored hashes.

Hashing is one-way. During login, the server hashes the password that the client sent and compares it with the stored hash. The server does not need to decrypt or store the original password.

## Encrypted Balances

Account balances are encrypted at rest.

If someone opens an account file directly, they should not see a readable balance like `1000.00`. The server decrypts the balance temporarily in memory, performs the transaction, encrypts the updated balance, and writes it back to disk.

The project uses a master key stored in:

```text
data/master.key
```

## Manual Usage

Start the server:

```sh
make run-server
```

In another terminal, start an interactive client:

```sh
make run-client
```

The client also supports command mode:

```sh
./build/bin/bank_client --user alice --pass alice123 --op balance
./build/bin/bank_client --user alice --pass alice123 --op deposit --amount 100
./build/bin/bank_client --user alice --pass alice123 --op withdraw --amount 50
./build/bin/bank_client --user alice --pass alice123 --op transfer --to 1002 --amount 25
```

## Important Files

- `src/bank_server.c`: creates the public FIFO, reads requests, starts worker threads, and sends responses.
- `src/bank_client.c`: creates the private FIFO and sends requests to the server.
- `src/account.c`: contains account operations, per-account mutexes, atomic updates, and transfer lock ordering.
- `src/auth.c`: loads users and verifies salted SHA-256 password hashes.
- `src/crypto_utils.c`: handles random bytes, hashing helpers, and encrypted account-file I/O.
- `src/init_data.c`: creates default users, password hashes, the master key, and encrypted account files.
- `scripts/demo.sh`: runs the concurrent demo.

## Cleanup

```sh
make clean
```

This removes compiled programs, object files, logs, and stale FIFO files. It does not remove initialized account data, so the generated files can still be inspected after the demo.

To remove generated runtime data too:

```sh
make distclean
```

## Limitations

This project is for an operating systems course. It demonstrates important ideas, but it is not production-bank secure.

Some real-world features are outside the scope of this project, such as TLS, database logging, audit records, multi-machine support, authenticated encryption, and crash recovery for a transfer that is interrupted exactly between two file writes.
