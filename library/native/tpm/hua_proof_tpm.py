#!/usr/bin/env python3
"""Device side of the TPM 2.0 hardware profile (tpm2-pytss, ESAPI).

Commands (binary values in and out are base64url, output is one JSON object):
  policy                         -> {"authPolicy": hex}  digest of PolicyAuthValue + PolicyCommandCode(TPM2_Sign)
  register <payload> <pin-file>  -> {"pubArea","certInfo","certSignature","signature"}  creates the key in the TPM,
                                    certifies it with the AIK over SHA-256(payload), signs the payload once
  sign <payload> <pin-file>      -> {"signature"}  one TPM2_Sign over SHA-256(payload) through the policy session

The PIN is read from a file (never from the command line, where other local users could see it). The key's private
part never leaves the TPM: only its TPM-wrapped blob is kept in the state directory. The AIK is a persistent handle
provisioned beforehand (see provision-aik.sh) and certified by the operator's attestation CA.
Environment: HUA_PROOF_TPM_TCTI (default device:/dev/tpmrm0), HUA_PROOF_TPM_STATE (default ~/.hua-proof-tpm), HUA_PROOF_TPM_AIK (0x81010002).
"""
import base64, hashlib, json, os, sys
from tpm2_pytss import (ESAPI, ESYS_TR, TPM2_ALG, TPM2_CC, TPM2_ECC, TPM2_RH, TPM2_SE, TPM2_ST, TPMA_OBJECT,
    TPM2B_AUTH, TPM2B_DATA, TPM2B_DIGEST, TPM2B_PRIVATE, TPM2B_PUBLIC, TPM2B_SENSITIVE_CREATE, TPMS_SENSITIVE_CREATE,
    TPMT_PUBLIC, TPMT_SIG_SCHEME, TPMT_SYM_DEF, TPMT_TK_HASHCHECK)

def b64(data): return base64.urlsafe_b64encode(bytes(data)).rstrip(b'=').decode()
def unb64(text): return base64.urlsafe_b64decode(text + '=' * (-len(text) % 4))
def out(obj): print(json.dumps(obj))

TCTI = os.environ.get('HUA_PROOF_TPM_TCTI', 'device:/dev/tpmrm0')
STATE = os.environ.get('HUA_PROOF_TPM_STATE', os.path.expanduser('~/.hua-proof-tpm'))
AIK = int(os.environ.get('HUA_PROOF_TPM_AIK', '0x81010002'), 16)
# Non-exportable (fixedTPM, fixedParent), generated inside (sensitiveDataOrigin), signing only. userWithAuth is clear:
# the key signs only through the policy below; noDA is clear: wrong PINs trigger the TPM's dictionary-attack lockout.
ATTRIBUTES = (TPMA_OBJECT.FIXEDTPM | TPMA_OBJECT.FIXEDPARENT | TPMA_OBJECT.SENSITIVEDATAORIGIN | TPMA_OBJECT.SIGN_ENCRYPT)

def read_pin(path):
    with open(path, 'rb') as f: pin = f.read().strip()
    if not 4 <= len(pin) <= 32: raise SystemExit('PIN must be 4 to 32 bytes')
    return pin

def policy_steps(ectx, session):
    ectx.policy_auth_value(session)
    ectx.policy_command_code(session, TPM2_CC.Sign)

def trial_policy(ectx):
    session = ectx.start_auth_session(ESYS_TR.NONE, ESYS_TR.NONE, TPM2_SE.TRIAL, TPMT_SYM_DEF(algorithm=TPM2_ALG.NULL), TPM2_ALG.SHA256)
    try:
        policy_steps(ectx, session)
        return bytes(ectx.policy_get_digest(session))
    finally: ectx.flush_context(session)

def storage_root(ectx):
    template = TPM2B_PUBLIC(TPMT_PUBLIC.parse('ecc256:aes128cfb', objectAttributes=(TPMA_OBJECT.RESTRICTED | TPMA_OBJECT.DECRYPT |
        TPMA_OBJECT.FIXEDTPM | TPMA_OBJECT.FIXEDPARENT | TPMA_OBJECT.SENSITIVEDATAORIGIN | TPMA_OBJECT.USERWITHAUTH)))
    handle, *_ = ectx.create_primary(TPM2B_SENSITIVE_CREATE(), template, ESYS_TR.OWNER)
    return handle

def signing_template(policy):
    public = TPMT_PUBLIC.parse('ecc256:ecdsa-sha256', objectAttributes=ATTRIBUTES)
    public.authPolicy = TPM2B_DIGEST(policy)
    return TPM2B_PUBLIC(public)

def sign(ectx, key, pin, payload):
    ectx.tr_set_auth(key, pin)
    session = ectx.start_auth_session(ESYS_TR.NONE, ESYS_TR.NONE, TPM2_SE.POLICY, TPMT_SYM_DEF(algorithm=TPM2_ALG.NULL), TPM2_ALG.SHA256)
    try:
        policy_steps(ectx, session)
        ticket = TPMT_TK_HASHCHECK(tag=TPM2_ST.HASHCHECK, hierarchy=TPM2_RH.NULL)
        digest = TPM2B_DIGEST(hashlib.sha256(payload).digest())
        return ectx.sign(key, digest, TPMT_SIG_SCHEME(scheme=TPM2_ALG.NULL), ticket, session1=session).marshal()
    finally: ectx.flush_context(session)

def main(argv):
    if not argv: raise SystemExit(__doc__)
    ectx = ESAPI(TCTI)
    try:
        if argv[0] == 'policy':
            return out({'authPolicy': trial_policy(ectx).hex()})
        if argv[0] not in ('register', 'sign') or len(argv) != 3: raise SystemExit(__doc__)
        payload, pin = unb64(argv[1]), read_pin(argv[2])
        os.makedirs(STATE, mode=0o700, exist_ok=True)
        blob = os.path.join(STATE, 'key.json')
        srk = storage_root(ectx)
        try:
            if argv[0] == 'register':
                sensitive = TPM2B_SENSITIVE_CREATE(TPMS_SENSITIVE_CREATE(userAuth=TPM2B_AUTH(pin)))
                private, public, *_ = ectx.create(srk, sensitive, signing_template(trial_policy(ectx)))
                key = ectx.load(srk, private, public)
                try:
                    ectx.tr_set_auth(key, pin)
                    aik = ectx.tr_from_tpmpublic(AIK)
                    attest, signature = ectx.certify(key, aik, TPM2B_DATA(hashlib.sha256(payload).digest()),
                        TPMT_SIG_SCHEME(scheme=TPM2_ALG.NULL), session1=ESYS_TR.PASSWORD, session2=ESYS_TR.PASSWORD)
                    used = sign(ectx, key, pin, payload)
                finally: ectx.flush_context(key)
                fd = os.open(blob, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                with os.fdopen(fd, 'w') as f: json.dump({'private': b64(private.marshal()), 'public': b64(public.marshal())}, f)
                return out({'pubArea': b64(public.publicArea.marshal()), 'certInfo': b64(bytes(attest)),
                            'certSignature': b64(signature.marshal()), 'signature': b64(used)})
            with open(blob) as f: saved = json.load(f)
            private, _ = TPM2B_PRIVATE.unmarshal(unb64(saved['private']))
            public, _ = TPM2B_PUBLIC.unmarshal(unb64(saved['public']))
            key = ectx.load(srk, private, public)
            try: return out({'signature': b64(sign(ectx, key, pin, payload))})
            finally: ectx.flush_context(key)
        finally: ectx.flush_context(srk)
    finally: ectx.close()

if __name__ == '__main__':
    main(sys.argv[1:])
