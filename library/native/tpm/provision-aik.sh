#!/bin/sh
# AIK provisioning with tpm2-tools, as an attestation CA requires it.
#   provision-aik.sh create            -> writes ek.pub (TPM2B_PUBLIC), aik.pem, aik.name in $HUA_PROOF_TPM_STATE; AIK persisted
#   provision-aik.sh activate <blob>   -> answers the CA's credential challenge (tpm2_makecredential) with the EK:
#                                         only the TPM holding both the EK and this AIK can recover the secret
# TPM2TOOLS_TCTI selects the TPM (device:/dev/tpmrm0 on a real machine).
set -eu
state=${HUA_PROOF_TPM_STATE:-$HOME/.hua-proof-tpm}; aik=${HUA_PROOF_TPM_AIK:-0x81010002}
mkdir -p "$state"; chmod 700 "$state"; cd "$state"
case "${1:-}" in
  create)
    # Without a resource manager (direct TCTI) transient objects stay loaded: flush them after every step.
    tpm2_createek -c ek.ctx -G rsa -u ek.pub >/dev/null; tpm2_flushcontext -t
    tpm2_createak -C ek.ctx -c aik.ctx -G rsa -g sha256 -s rsassa -u aik.pem -f pem -n aik.name >/dev/null; tpm2_flushcontext -t
    tpm2_evictcontrol -C o -c aik.ctx "$aik" >/dev/null; tpm2_flushcontext -t
    echo "{\"ekPublic\":\"$(base64 -w0 ek.pub | tr '+/' '-_' | tr -d '=')\",\"aikName\":\"$(od -An -v -tx1 aik.name | tr -d ' \n')\",\"aikPem\":\"$(base64 -w0 aik.pem)\"}"
    ;;
  activate)
    printf '%s' "$2" | tr '_-' '/+' | base64 -d 2>/dev/null > cred.blob || true
    tpm2_startauthsession --policy-session -S session.ctx
    tpm2_policysecret -S session.ctx -c e >/dev/null
    tpm2_activatecredential -c "$aik" -C ek.ctx -i cred.blob -o secret.out -P "session:session.ctx" >/dev/null
    tpm2_flushcontext session.ctx; tpm2_flushcontext -t
    echo "{\"secret\":\"$(base64 -w0 secret.out | tr '+/' '-_' | tr -d '=')\"}"
    rm -f secret.out cred.blob
    ;;
  *) echo "usage: provision-aik.sh create | activate <credential-blob-base64url>" >&2; exit 2 ;;
esac
