"""Independent reading of signed trust metadata fixtures (not a production trust store)."""
import base64
import hashlib
import json
from pathlib import Path
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


def decode(text):
    return base64.urlsafe_b64decode(text + '='*((-len(text))%4))


def enc(binary):
    return base64.urlsafe_b64encode(binary).decode().rstrip('=')


def canon(value):
    return json.dumps(value, ensure_ascii=True, separators=(',', ':')).encode()


def verified_body(token, authority, realm, now):
    h,p,s=token.split('.')
    header=json.loads(decode(h))
    kid=header['kid']
    signer,pub=authority[kid]
    assert decode(h)==canon({'alg':'Ed25519','typ':'hua-proof-v1','kid':kid})
    payload=json.loads(decode(p))
    assert decode(p)==canon(payload)
    assert payload[:5]==[1,signer,'service','distributed-trust-snapshot-v1',realm]
    pub.verify(decode(s),(h+'.'+p).encode('ascii'))
    assert payload[6]<=now<payload[7]
    body=decode(payload[8])
    doc=json.loads(body)
    assert body==canon(doc) and doc[:2]==[1,realm] and doc[3:5]==payload[6:8]
    return kid,doc


def main():
    file=Path(__file__).resolve().parent.parent/'vectors/distributed-trust-v1.json'
    v=json.loads(file.read_text())
    trusted={}
    for k in v['authorities']:
        raw=decode(k['raw'])
        assert enc(hashlib.sha256(raw).digest())==k['kid']
        trusted[k['kid']]=(k['id'],Ed25519PublicKey.from_public_bytes(raw))
    accepted=0
    active=set()
    retired=set()
    for c in v['conditions']:
        try:
            pairs=[verified_body(token,trusted,v['realm'],v['at']) for token in c['tokens']]
            assert len(set(a for a,_ in pairs))==len(pairs)
            if len(pairs)<2:
                status='quorum_missing'
            else:
                doc=pairs[0][1]
                assert all(d==doc for _,d in pairs)
                _,_,ver,_,_,rows,closed=doc
                assert all(row[0] not in closed for row in rows)
                latest={row[2] for row in rows}
                if ver<accepted:
                    status='trust_rollback'
                elif latest & retired:
                    status='retired_key'
                else:
                    retired.update(active-latest)
                    accepted=ver
                    active=latest
                    status='accepted'
        except InvalidSignature:
            status='invalid_signature'
        assert status==c['after'], (status,c['after'])
        assert len(active)==c['workloadCount'], len(active)
        print('OK:',status)
    print(f"{len(v['conditions'])} distributed-trust checkpoints verified independently.")

if __name__=='__main__':
    main()
