#!/bin/sh
# Starts a fresh software TPM 2.0 (state lost when the container stops), then waits.
set -eu
state=$(mktemp -d)
swtpm socket --tpm2 --tpmstate dir="$state" --server type=tcp,port=2321,bindaddr=127.0.0.1 \
  --ctrl type=tcp,port=2322,bindaddr=127.0.0.1 --flags not-need-init,startup-clear --daemon
exec sleep infinity
