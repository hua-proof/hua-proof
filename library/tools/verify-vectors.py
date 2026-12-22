"""Independent, read-only Python verifier for the origin-v1 fixture."""
import base64
import hashlib
import json
import re
from pathlib import Path
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


def text64(data):
    return base64.urlsafe_b64encode(data).decode('ascii').rstrip('=')


def bytes64(text):
    if not isinstance(text, str) or not re.fullmatch(r'[A-Za-z0-9_-]+', text):
        raise ValueError('base64url')
    binary = base64.urlsafe_b64decode(text + '=' * ((-len(text)) % 4))
    if text64(binary) != text:
        raise ValueError('noncanonical base64')
    return binary


def canonical(obj):
    return json.dumps(obj, ensure_ascii=True, separators=(',', ':')).encode()


def verify(token, pins, context, now, receipts):
    try:
        assert len(token) <= 120000
        a, b, c = token.split('.')
        header = json.loads(bytes64(a))
        kid = header['kid']
        assert len(bytes64(kid)) == 32
        assert bytes64(a) == canonical(dict(alg='Ed25519', typ='hua-proof-v1', kid=kid))
        proof = json.loads(bytes64(b))
        assert bytes64(b) == canonical(proof)
        v, actor, role, purpose, audience, nonce, start, end, message = proof
        assert v == 1 and len(bytes64(nonce)) == 24 and 0 < len(bytes64(message)) <= 65536
        assert isinstance(start, int) and isinstance(end, int) and 0 <= start < end <= 9007199254740991
        assert end-start <= 86400000
        signature = bytes64(c)
        assert len(signature) == 64
        assert role in ['service', 'installation', 'agent', 'device']
        for name in (actor, purpose, audience):
            assert re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._:/@-]{0,127}', name)
    except (ValueError, TypeError, KeyError, AssertionError):
        return 'refused', 'malformed'
    pin = pins.get(kid)
    if not pin:
        return 'not_established', 'unknown_signer'
    public_key, expected_actor, expected_role = pin
    try:
        public_key.verify(signature, (a+'.'+b).encode('ascii'))
    except InvalidSignature:
        return 'refused', 'invalid_signature'
    if (actor, role) != (expected_actor, expected_role) or (actor, role) != (context['subject'],context['role']):
        return 'refused', 'unexpected_identity'
    if (purpose,audience) != (context['purpose'],context['audience']):
        return 'refused', 'wrong_context'
    if now >= end or start > now+30000:
        return 'refused', 'outside_validity_window'
    receipt = actor, audience, nonce
    if receipt in receipts:
        return 'refused', 'already_received'
    receipts.add(receipt)
    return 'accepted', 'verified'


def main():
    doc = json.loads((Path(__file__).resolve().parent.parent/'vectors/origin-v1.json').read_text())
    raw = bytes64(doc['key'])
    assert text64(hashlib.sha256(raw).digest()) == doc['id']
    ctx = doc['context']
    pins = {doc['id']: (Ed25519PublicKey.from_public_bytes(raw),ctx['subject'],ctx['role'])}
    receipts = set()
    for case in doc['rows']:
        at = case[3] if len(case) == 4 else doc['now']
        got = verify(case[0],pins,ctx,at,receipts)
        if got != tuple(case[1:3]):
            raise AssertionError(f'{got} != {case[1:3]}')
        print('OK:', *got)
    print(f"{len(doc['rows'])} origin-v1 vectors verified independently.")


if __name__ == '__main__':
    main()
