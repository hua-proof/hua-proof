"""Independent decoder and test oracle for the profile switch-over of a managed realm: Ed25519 (profile 1) to
ML-DSA-65 (profile 2), or to the composite ML-DSA-65 + Ed25519 key of RFC 10073 (profile 3).

This fixture verifier is not a production trust store. It uses its own decoder, policy checks and Python
cryptography's public-key verifiers; the composite message representative is assembled here from RFC 10073,
section 3.2, without reading the library.
"""
import base64
from hashlib import sha256, sha512
import json
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat, load_der_public_key

# RFC 10073, id-MLDSA65-Ed25519-SHA512, with the application context of hua-proof-v3.
PREFIX = b'CompositeAlgorithmSignatures2025'
LABEL = b'COMPSIG-MLDSA65-Ed25519-SHA512'
CONTEXT = b'hua-proof-v3'
ML_KEY, ML_SPKI, COMPOSITE_KEY, ML_SIG, ED_SIG = 1952, 1974, 1984, 3309, 64
HEADERS = {1: ('Ed25519', 'hua-proof-v1'), 2: ('ML-DSA-65', 'hua-proof-v2'), 3: ('MLDSA65-Ed25519-SHA512', 'hua-proof-v3')}


def enc(value):
    return base64.urlsafe_b64encode(value).decode().rstrip('=')


def dec(value):
    decoded = base64.urlsafe_b64decode(value + '='*((-len(value))%4))
    if enc(decoded) != value:
        raise ValueError('noncanonical base64url')
    return decoded


def digest(body):
    return enc(sha256(body).digest())


def canonical(obj):
    return json.dumps(obj,ensure_ascii=True,separators=(',', ':')).encode()


def legacy_key(der):
    """A key of the first profile, given as an Ed25519 SPKI: (profile, verifier, kid)."""
    key = load_der_public_key(der)
    if not isinstance(key,Ed25519PublicKey):
        raise ValueError('unexpected signing family')
    raw = key.public_bytes(Encoding.Raw,PublicFormat.Raw)
    def check(signature, signed):
        if len(signature) != ED_SIG:
            raise ValueError('invalid signature length')
        key.verify(signature,signed)
    return 1,check,digest(raw)


def new_key(raw):
    """A key after the switch-over, in its directory form; its length tells the profile, and the key decides it."""
    if len(raw) == ML_SPKI:
        key = load_der_public_key(raw)
        if not isinstance(key,MLDSA65PublicKey) or key.public_bytes(Encoding.DER,PublicFormat.SubjectPublicKeyInfo) != raw:
            raise ValueError('unexpected signing family or noncanonical key')
        def check(signature, signed):
            if len(signature) != ML_SIG:
                raise ValueError('invalid signature length')
            key.verify(signature,signed)
        return 2,check,digest(raw)
    if len(raw) == COMPOSITE_KEY:
        post = MLDSA65PublicKey.from_public_bytes(raw[:ML_KEY])
        classical = Ed25519PublicKey.from_public_bytes(raw[ML_KEY:])
        def check(signature, signed):
            if len(signature) != ML_SIG+ED_SIG:
                raise ValueError('invalid signature length')
            # RFC 10073, section 3.2 and 3.3: M' = Prefix || Label || len(ctx) || ctx || SHA-512(M); both must verify.
            representative = PREFIX+LABEL+bytes([len(CONTEXT)])+CONTEXT+sha512(signed).digest()
            post.verify(signature[:ML_SIG],representative,LABEL)
            classical.verify(signature[ML_SIG:],representative)
        return 3,check,digest(raw)
    raise ValueError('invalid new-profile key')


def packet(token, pins, now):
    h,p,s = token.split('.')
    header = json.loads(dec(h))
    kid = header['kid']
    profile,check,actor,role = pins[kid]
    alg,typ = HEADERS[profile]
    if dec(h) != canonical(dict(alg=alg,typ=typ,kid=kid)):
        raise ValueError('unsupported profile or header')
    payload=json.loads(dec(p))
    if dec(p)!=canonical(payload) or len(payload)!=9 or payload[:3]!=[profile,actor,role]:
        raise ValueError('noncanonical packet or unexpected signer')
    body=dec(payload[8])
    if now>=payload[7] or payload[6]>now+30_000:
        raise ValueError('expired proof')
    check(dec(s),(h+'.'+p).encode('ascii'))
    return kid,payload,body


def roster(records, reader):
    pins = {}
    for item in records:
        profile,check,kid = reader(dec(item['key'] if 'key' in item else item['der']))
        pins[kid] = (profile,check,item['id'],'service')
    return pins


def quorum(tokens,pins,realm,purpose,now):
    seen=set()
    bodies=[]
    for tok in tokens:
        kid,p,body=packet(tok,pins,now)
        assert p[3:5]==[purpose,realm] and kid not in seen
        seen.add(kid);bodies.append((p,body))
    assert len(seen)>=2 and all(body==bodies[0][1] for _,body in bodies)
    return bodies


def check_file(name, new_profiles):
    doc=json.loads((Path(__file__).resolve().parent.parent/'vectors'/name).read_text())
    realm,now,cutover=map(doc.get,('realm','now','cutover'))
    old_proof=quorum(doc['legacy'],roster(doc['legacyAuthorities'],legacy_key),realm,'distributed-trust-snapshot-v1',now)
    old=json.loads(old_proof[0][1])
    old_pins={}
    for actor,role,raw,_ in old[5]:
        key=Ed25519PublicKey.from_public_bytes(dec(raw))
        def check(signature, signed, key=key):
            if len(signature) != ED_SIG:
                raise ValueError('invalid signature length')
            key.verify(signature,signed)
        old_pins[digest(dec(raw))]=(1,check,actor,role)
    body=dec(doc['document']['body'])
    directory=dec(doc['document']['directory'])
    plan=json.loads(body)
    assert body==canonical(plan)
    assert plan[:6]==[1,realm,old[2],digest(old_proof[0][1]),now,cutover]
    assert old[4]==cutover and plan[6]>cutover and plan[7]==digest(directory)
    rows,closed=json.loads(directory)
    assert directory==canonical([rows,closed]) and closed==old[6]
    assert [[e[0],e[1],e[3]] for e in rows]==[[e[0],e[1],e[3]] for e in old[5]]
    new_authorities=roster(doc['newAuthorities'],new_key)
    assert {v[0] for v in new_authorities.values()} <= new_profiles
    for field,pins in [('legacyApprovals',roster(doc['legacyAuthorities'],legacy_key)),('newApprovals',new_authorities)]:
        results=quorum(doc[field],pins,realm,'profile-transfer-v1',now)
        assert all(b==body and p[6:8]==[now,cutover] for p,b in results)
    new_pins={}
    for actor,role,raw,_ in rows:
        profile,check,kid=new_key(dec(raw))
        assert profile in new_profiles
        new_pins[kid]=(profile,check,actor,role)
    holders=set()
    for tok in doc['possessions']:
        kid,p,b=packet(tok,new_pins,now)
        assert kid not in holders and p[3:5]==['profile-key-possession-v1',realm]
        assert b==digest(body).encode()
        holders.add(kid)
    assert holders==set(new_pins)
    expect=doc['expected']
    audience='managed-v1:'+digest(canonical([realm,expect['audience']]))
    for step in doc['steps']:
        before=step['now']<cutover
        try:
            _,p,_=packet(step['token'],old_pins if before else new_pins,step['now'])
            assert p[1:5]==[expect['subject'],expect['role'],expect['purpose'],audience]
            status='accepted'
        except (ValueError,KeyError,InvalidSignature):
            status='refused'
        assert status==step['expected'], (name, step['now'], status)
        print('OK:',name,1 if before else p[0] if status=='accepted' else 'new',status)


def main():
    check_file('agility-mldsa65.json',{2})
    check_file('agility-composite.json',{2,3})
    print('Cross-language: legacy/new quorums, unchanged identity, key possession and cutoff verified, '
          'for ML-DSA-65 and for composite keys (both signatures required).')


if __name__=='__main__':
    main()
