# Build script for the Secure Multi-threaded Banking System.
#
# Target platform:
#   Linux or WSL/Linux with gcc, pthreads, make, and OpenSSL headers installed.
#
# Main targets:
#   make              build bank_server, bank_client, and init_data
#   make init         generate users.auth, master.key, and encrypted accounts
#   make run-server   start the server manually
#   make run-client   start the interactive client manually
#   make demo         run the full concurrent demonstration
#   make clean        remove build products and stale FIFO files
#   make distclean    remove build products and generated runtime data
#
# Generated runtime data:
#   data/ is intentionally created by make init or make demo.
#   They do not need to be submitted as source files.

CC := gcc

# Strict warning flags are enabled because this is a C project handling fixed
# buffers, IPC structs, and file I/O. -D_POSIX_C_SOURCE exposes POSIX APIs such
# as mkfifo, sigaction, and pthread-related declarations under std=c11.
CFLAGS := -Wall -Wextra -Werror -pedantic -std=c11 -D_POSIX_C_SOURCE=200809L -Iheaders

# The server uses pthreads for concurrent request handling and OpenSSL libcrypto
# for authentication/encryption helpers. The client only uses local IPC helpers,
# so it does not need to link libcrypto directly.
SERVER_LDLIBS := -pthread -lcrypto -lm
CLIENT_LDLIBS := -lm
INIT_LDLIBS := -lcrypto

BUILDDIR := build
BINDIR := $(BUILDDIR)/bin
OBJDIR := $(BUILDDIR)/obj

BANK_SERVER := $(BINDIR)/bank_server
BANK_CLIENT := $(BINDIR)/bank_client
INIT_DATA := $(BINDIR)/init_data
DEMO_SCRIPT := scripts/demo.sh

# Object groups are separated by executable. Shared modules such as ipc.o,
# auth.o, and crypto_utils.o are reused where needed.
SERVER_OBJS := $(OBJDIR)/bank_server.o $(OBJDIR)/account.o $(OBJDIR)/auth.o $(OBJDIR)/crypto_utils.o $(OBJDIR)/ipc.o
CLIENT_OBJS := $(OBJDIR)/bank_client.o $(OBJDIR)/ipc.o
INIT_OBJS := $(OBJDIR)/init_data.o $(OBJDIR)/auth.o $(OBJDIR)/crypto_utils.o

.PHONY: all bank_server bank_client init_data clean distclean init run-server run-client demo test

# Default build: produce all three executables.
all: $(BANK_SERVER) $(BANK_CLIENT) $(INIT_DATA)

bank_server: $(BANK_SERVER)

bank_client: $(BANK_CLIENT)

init_data: $(INIT_DATA)

$(BINDIR) $(OBJDIR):
	mkdir -p $@

# bank_server:
#   Creates /tmp/smbs_public_fifo, loads users/auth/account state, creates a
#   pthread worker per request, and performs synchronized account operations.
$(BANK_SERVER): $(SERVER_OBJS) | $(BINDIR)
	$(CC) $(CFLAGS) -pthread -o $@ $^ $(SERVER_LDLIBS)

# bank_client:
#   Provides both interactive CLI mode and automated command mode. Each client
#   creates a private FIFO and sends requests to the public FIFO.
$(BANK_CLIENT): $(CLIENT_OBJS) | $(BINDIR)
	$(CC) $(CFLAGS) -o $@ $^ $(CLIENT_LDLIBS)

# init_data:
#   Creates demo credentials and encrypted account files. This is separate from
#   the server so initialization is explicit and repeatable.
$(INIT_DATA): $(INIT_OBJS) | $(BINDIR)
	$(CC) $(CFLAGS) -o $@ $^ $(INIT_LDLIBS)

# Generic C compilation rule. Any header change rebuilds all object files so
# shared protocol or API changes cannot leave stale objects behind.
$(OBJDIR)/%.o: src/%.c headers/*.h | $(OBJDIR)
	$(CC) $(CFLAGS) -c -o $@ $<

# Initialize persistent demo state:
#   data/users.auth
#   data/master.key
#   data/accounts/ACCOUNT_ID.acct
init: all
	$(INIT_DATA)

# Manual server/client targets for interactive testing in two terminals.
run-server: all
	$(BANK_SERVER)

run-client: all
	$(BANK_CLIENT)

# Full automated demonstration. scripts/demo.sh reinitializes data, starts the
# server, launches concurrent clients, prints final balances, shows encrypted
# storage, and stops the server.
demo: all
	chmod +x $(DEMO_SCRIPT)
	$(DEMO_SCRIPT)

# Automated regression and concurrency checks. Unlike the presentation demo,
# this target fails immediately when an expected result is not observed.
test: all
	chmod +x scripts/test.sh
	scripts/test.sh

# Clean build products and stale FIFOs. This target intentionally does not
# remove data/ because a user may want to inspect generated state after
# make init or make demo.
clean:
	rm -rf $(BUILDDIR) demo_server.log
	rm -f /tmp/smbs_public_fifo /tmp/smbs_client_*.fifo

# Remove generated runtime data too, leaving only source, headers, scripts, and
# documentation.
distclean: clean
	rm -rf data
