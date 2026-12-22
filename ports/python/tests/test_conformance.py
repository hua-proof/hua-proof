"""Conformance and behaviour tests. Run from ports/python:  python -m unittest discover -s tests -v"""
from __future__ import annotations

import copy
import json
import shutil
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from hua_proof import (ClockRewindError, Ed25519Identity, InputError, MlDsa65Identity, Pin, ReplayStore,  # noqa: E402
                           TrustRealm, Verdict, Verifier, managed_audience, sign_managed_packet, verify_pq, CompositeIdentity, verify_composite)
from hua_proof import conformance  # noqa: E402
from hua_proof._codec import b64, canonical_b64, canonical_json_bytes, js_parse, js_stringify  # noqa: E402
from hua_proof.pq import KEY_DER, SIGNATURE_SIZE  # noqa: E402

VECTORS = conformance.load()
T = 1_800_000_000_000
LIBRARY = ROOT.parents[1] / "library"


def trust_realm_from_vectors() -> TrustRealm:
    t = VECTORS["trust"]
    p = t["policy"]
    return TrustRealm(t["realm"], [(a["id"], canonical_b64(a["publicKey"], 32, 32)) for a in p["authorities"]],
                      p["threshold"], max_age_ms=p["maxAgeMs"], min_sequence=p["minSequence"])


def seeded(identity_id: str, section: str = "trust") -> Ed25519Identity:
    return conformance.seeded(next(d for d in VECTORS[section]["identities"] if d["id"] == identity_id))


class Conformance(unittest.TestCase):
    def test_all_91_reference_cases(self):
        results = conformance.run(VECTORS)
        self.assertEqual(len(results), 91)
        for r in results:
            with self.subTest(section=r.section, label=r.label):
                self.assertEqual(r.got, r.want)
        counts = {}
        for r in results:
            counts[r.section] = counts.get(r.section, 0) + 1
        self.assertEqual(counts, {"ed25519.signing": 3, "ed25519.verification": 20, "managedAudience": 3,
                                  "trust": 21, "mldsa65": 6, "weakKeys.pinning": 7, "weakKeys.trust": 7, "composite.verification": 17, "composite.weakKeys": 7})

    def test_the_comparison_can_fail(self):
        """Negative control: a single altered expectation must be detected."""
        tampered = copy.deepcopy(VECTORS)
        tampered["ed25519"]["verification"][16]["reason"] = "already_received"
        tampered["trust"]["steps"][11]["reason"] = "trust_rollback"
        token = tampered["ed25519"]["signing"][0]["token"]
        tampered["ed25519"]["signing"][0]["token"] = token[:-1] + ("B" if token.endswith("A") else "A")
        failed = [r.label for r in conformance.run(tampered) if not r.ok]
        self.assertEqual(len(failed), 3, failed)


class ReplayAndClock(unittest.TestCase):
    def setUp(self):
        self.issuer = seeded("atlas-synthetic", "ed25519")
        self.expected = {"subject": self.issuer.id, "role": "service", "purpose": "door-command", "audience": "lock-17"}
        self.token = self.issuer.sign_packet(purpose="door-command", audience="lock-17", body=b"open", now=T,
                                             ttl_ms=60_000)

    def test_export_import_keeps_replay_refusal(self):
        v = Verifier([self.issuer.pin()])
        self.assertEqual(v.verify(self.token, self.expected, T).reason, "verified")
        restored = Verifier.import_state(json.loads(json.dumps(v.export_state())))
        again = restored.verify(self.token, self.expected, T + 1)
        self.assertEqual((again.status, again.reason), ("refused", "already_received"))
        self.assertEqual(restored.store.last_seen, T + 1)

    def test_rewind_beyond_30_s_raises_and_changes_nothing(self):
        v = Verifier([self.issuer.pin()])
        v.verify(self.token, self.expected, T)
        with self.assertRaises(ClockRewindError):
            v.verify(self.token, self.expected, T - 30_001)
        self.assertEqual(v.store.last_seen, T)
        # 30 000 ms back is evaluated at the latest time seen: still a verdict, here a replay refusal
        self.assertEqual(v.verify(self.token, self.expected, T - 30_000).reason, "already_received")
        self.assertEqual(v.store.last_seen, T)

    def test_receipts_are_purged_at_expiry(self):
        store = ReplayStore()
        self.assertTrue(store.consume("a", "b", "n" * 32, 10, 0))
        self.assertFalse(store.consume("a", "b", "n" * 32, 10, 9))
        self.assertTrue(store.consume("a", "b", "n" * 32, 20, 10))
        self.assertTrue(store.consume("a", "b", "m" * 32, 30, 10))
        restored = ReplayStore.import_state(json.loads(json.dumps(store.export_state())))
        self.assertFalse(restored.consume("a", "b", "n" * 32, 99, 19))
        self.assertTrue(restored.consume("a", "b", "n" * 32, 99, 20))  # expiry <= now: purged first
        self.assertFalse(restored.consume("a", "b", "m" * 32, 99, 29))
        self.assertEqual([r[2][0] for r in restored.export_state()["receipts"]], ["m", "n"])

    def test_trust_history_survives_export_import_at_every_step(self):
        realm = trust_realm_from_vectors()
        for step in VECTORS["trust"]["steps"]:
            realm = TrustRealm.import_state(json.loads(json.dumps(realm.export_state())))
            if step["kind"] == "apply":
                v = realm.apply_snapshot(step["tokens"], step["now"])
            else:
                v = realm.verify_managed(step["token"], step["expected"], step["now"])
            with self.subTest(step=step["label"]):
                self.assertEqual((v.status, v.reason), (step["status"], step["reason"]))

    def test_managed_packet_is_consumed_once(self):
        realm = trust_realm_from_vectors()
        first = VECTORS["trust"]["steps"][0]
        self.assertEqual(realm.apply_snapshot(first["tokens"], first["now"]).reason, "trust_updated")
        step = VECTORS["trust"]["steps"][1]
        self.assertEqual(realm.verify_managed(step["token"], step["expected"], step["now"]).reason,
                         "verified_with_fresh_trust")
        again = realm.verify_managed(step["token"], step["expected"], step["now"] + 1)
        self.assertEqual((again.status, again.reason), ("refused", "already_received"))


class IntegratorErrorsRaiseHostileInputNever(unittest.TestCase):
    def test_invalid_integrator_input_raises(self):
        v = Verifier()
        good = {"subject": "a", "role": "service", "purpose": "p", "audience": "x"}
        for bad in ({**good, "subject": "-bad"}, {**good, "role": "admin"}, {**good, "audience": ""}, None):
            with self.assertRaises(InputError):
                v.verify("x", bad, T)
        for now in (-1, True, "1", 2 ** 53, 1.5):
            with self.assertRaises(InputError):
                v.verify("x", good, now)
        with self.assertRaises(InputError):
            managed_audience("realm", "bad audience")

    def test_hostile_tokens_never_raise(self):
        issuer = seeded("atlas-synthetic", "ed25519")
        good = issuer.sign_packet(purpose="p", audience="x", body=b"b", now=T)
        h, p, s = good.split(".")
        hostile = [None, 7, "", ".", "..", "a.b.c", good + ".", "é" * 70_000, "a" * 200_000, good.replace(".", " "),
                   b64(b"null") + "." + p + "." + s, b64(b"[]") + "." + p + "." + s,
                   b64(b'{"kid":[1]}') + "." + p + "." + s, b64(b"\xff\xfe") + "." + p + "." + s,
                   b64(b"[" * 100 + b"]" * 100) + "." + p + "." + s, h + "." + b64(b"[" * 40_000) + "." + s,
                   h + "." + b64(b"NaN") + "." + s, h + "." + p + "." + s[:-1] + "=", ["list"], {"d": 1}]
        expected = {"subject": issuer.id, "role": issuer.role, "purpose": "p", "audience": "x"}
        realm = trust_realm_from_vectors()
        verifier = Verifier([issuer.pin()])
        pq_pin = VECTORS["mldsa65"]["pins"][0]
        from hua_proof import PqPin
        for token in hostile:
            with self.subTest(token=repr(token)[:40]):
                for verdict in (verifier.verify(token, expected, T), realm.verify_managed(token, expected, T),
                                verify_pq(token, [PqPin(pq_pin["id"], pq_pin["role"], pq_pin["publicKey"])],
                                          expected, T),
                                realm.apply_snapshot([token, token], T), realm.apply_snapshot(token, T)):
                    self.assertIsInstance(verdict, Verdict)
                    self.assertNotEqual(verdict.status, "accepted")


class PostQuantum(unittest.TestCase):
    def test_port_key_signs_and_verifies(self):
        key = MlDsa65Identity.generate("port-pq", "service")
        self.assertEqual(len(key.spki), KEY_DER)
        token = key.sign_packet(purpose="door-command", audience="lock-17", body=b"open", now=T)
        self.assertEqual(len(canonical_b64(token.split(".")[2], 1, 5000)), SIGNATURE_SIZE)
        expected = {"subject": "port-pq", "role": "service", "purpose": "door-command", "audience": "lock-17"}
        self.assertEqual(verify_pq(token, [key.pin()], expected, T).reason, "verified")
        flipped = token[:-4] + ("BBBB" if token.endswith("AAAA") else "AAAA")
        self.assertEqual(verify_pq(flipped, [key.pin()], expected, T).reason, "invalid_signature")
        # same fixed 22-byte SPKI prefix as the reference key in the vectors
        ref = canonical_b64(VECTORS["mldsa65"]["pins"][0]["publicKey"], KEY_DER, KEY_DER)
        self.assertEqual(key.spki[:22], ref[:22])
        again = MlDsa65Identity.from_seed("port-pq", "service", key.private_seed())
        self.assertEqual(again.spki, key.spki)


class Composite(unittest.TestCase):
    """Profile 3: RFC 10073 id-MLDSA65-Ed25519-SHA512, both signatures over the same bytes."""

    def test_rfc10073_official_vector(self):
        import base64
        from hua_proof.composite import CONTEXT, composite_key_from_bytes, composite_verify
        v = json.loads((LIBRARY / "test" / "vectors-real" / "rfc10073" / "mldsa65-ed25519.json").read_text("utf-8"))
        m, ctx, pk, sk, s, sc = (base64.b64decode(v[k], validate=True) for k in
                                 ("message", "context", "publicKey", "privateKey", "signature", "signatureWithContext"))
        key = composite_key_from_bytes(pk)
        self.assertTrue(composite_verify(key, m, s, b""), "signature over the empty context")
        self.assertTrue(composite_verify(key, m, sc, ctx), "signature over the given context")
        self.assertFalse(composite_verify(key, m, s, ctx) or composite_verify(key, m, sc, b""))
        self.assertFalse(composite_verify(key, m, s, CONTEXT), "the profile context is never the empty one")
        identity = CompositeIdentity.from_private_key("rfc-vector", "service", sk)
        self.assertEqual(identity.public_key_bytes, pk, "the RFC private key gives the RFC public key")
        self.assertEqual(identity.private_key(), sk, "the private key is kept in the RFC 10073 form")

    def test_round_trip_and_each_altered_half(self):
        from hua_proof.composite import ML_SIGNATURE, SIGNATURE_SIZE as C_SIZE
        key = CompositeIdentity.generate("agent-a", "agent")
        expected = {"subject": "agent-a", "role": "agent", "purpose": "order", "audience": "shop"}
        token = key.sign_packet(purpose="order", audience="shop", body=b"x", now=T)
        self.assertEqual(verify_composite(token, [key.pin()], expected, T).reason, "verified")
        h, p, s = token.split(".")
        sig = bytearray(canonical_b64(s, C_SIZE, C_SIZE))
        for at in (0, ML_SIGNATURE - 1, ML_SIGNATURE, C_SIZE - 1):
            bad = bytearray(sig)
            bad[at] ^= 1
            with self.subTest(at=at):
                self.assertEqual(verify_composite(h + "." + p + "." + b64(bytes(bad)), [key.pin()], expected, T).reason,
                                 "invalid_signature")
        with self.assertRaises(InputError):
            CompositeIdentity.from_private_key("x", "agent", b"\0" * 63)


class JsonLikeJavaScript(unittest.TestCase):
    """Differential check against Node (the reference runtime). Skipped only if node is absent."""

    CORPUS = ['1', '1.0', '-0', '0', '1e3', '1E3', '1e+21', '1e21', '123456789012345678901', '9007199254740992',
              '9007199254740993', '1.5', '0.000001', '1e-7', '0.1', '-1.25e-10', '1e400', '[1,2]', '[1, 2]',
              '{"b":1,"a":2}', '{"2":1,"1":2,"a":3}', '{"a":1,"a":2}', '{"4294967295":1,"4294967294":2}',
              '"\\u00e9"', '"é"', '"\\ud800"', '"\\ud83d\\ude00"', '"😀"', '"\\u007f"', '"\u007f"', '"\\u001f"',
              '"\\n"', '"\\/"', '"\\u2028"', '" "', 'true', 'null', '"a\\"b"', '01', 'NaN', '[1,]', '{"__proto__":1}',
              '[100,1e2,1.10]', '[-9007199254740991]', '"\\uDEAD"', '5e-324', '1.7976931348623157e308']

    @unittest.skipIf(shutil.which("node") is None, "node not installed")
    def test_canonical_decisions_match_node(self):
        script = ("const c=JSON.parse(require('fs').readFileSync(0,'utf8'));"
                  "console.log(JSON.stringify(c.map(t=>{try{const v=JSON.parse(t);"
                  "return [true,JSON.stringify(v)]}catch{return [false,null]}})));")
        out = subprocess.run(["node", "-e", script], input=json.dumps(self.CORPUS), capture_output=True,
                             text=True, encoding="utf-8", check=True).stdout
        for text, (parses, reference) in zip(self.CORPUS, json.loads(out)):
            with self.subTest(text=text):
                try:
                    mine = js_stringify(js_parse(text))
                except Exception:  # noqa: BLE001
                    mine = None
                self.assertEqual(mine is not None, parses)
                if parses:
                    self.assertEqual(mine, reference)
                    canonical = True
                    try:
                        canonical_json_bytes(text.encode("utf-8"))
                    except Exception:  # noqa: BLE001
                        canonical = False
                    self.assertEqual(canonical, reference.encode("utf-8") == text.encode("utf-8"))

    @unittest.skipIf(shutil.which("node") is None, "node not installed")
    def test_config_digest_matches_reference(self):
        script = ("import {IdentityStore,configureTrustRealm,toPublicKey} from './src/index.mjs';"
                  "import {readFileSync} from 'node:fs';"
                  "const v=JSON.parse(readFileSync('./vectors/conformance-v1.json','utf8')),p=v.trust.policy,s=new IdentityStore();"
                  "console.log(configureTrustRealm(s,{realm:v.trust.realm,threshold:p.threshold,maxAgeMs:p.maxAgeMs,"
                  "minSequence:p.minSequence,authorities:p.authorities.map(a=>({id:a.id,publicKey:toPublicKey(Buffer.from(a.publicKey,'base64url'))}))}));")
        out = subprocess.run(["node", "--no-warnings", "--input-type=module", "-e", script], cwd=LIBRARY,
                             capture_output=True, text=True, check=True).stdout.strip()
        self.assertEqual(trust_realm_from_vectors().config_digest, out)


IDENTITY_POINT = bytes([1]) + bytes(31)


class WeakKeys(unittest.TestCase):
    def test_identity_point_forges_any_message_without_the_check(self):
        """Why the check exists: with A = identity, R = B and s = 1 verify for any message in OpenSSL."""
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        base = bytes.fromhex("5866666666666666666666666666666666666666666666666666666666666666")
        forged = base + (1).to_bytes(32, "little")
        Ed25519PublicKey.from_public_bytes(IDENTITY_POINT).verify(forged, b"any message at all")  # no error

    def test_weak_keys_are_refused_at_every_entry(self):
        for case in VECTORS["weakKeys"]:
            raw = canonical_b64(case["publicKey"], 32, 32)
            with self.subTest(case=case["label"]):
                with self.assertRaises(InputError):
                    Verifier().add_pin("weak", "device", raw)
                with self.assertRaises(InputError):
                    Verifier([Pin("weak", "device", raw)])
                with self.assertRaises(InputError):
                    TrustRealm("r", [("authority-a", raw), ("authority-b", seeded("authority-b").public_key)])

    def test_weak_key_from_an_older_export_never_verifies(self):
        issuer = seeded("atlas-synthetic", "ed25519")
        state = Verifier([issuer.pin()]).export_state()
        state["pins"].append({"id": "legacy", "role": "device", "publicKey": b64(IDENTITY_POINT), "active": True})
        restored = Verifier.import_state(json.loads(json.dumps(state)))
        forged_payload = issuer.sign_packet(purpose="p", audience="x", body=b"b", now=T)
        h, p, _ = forged_payload.split(".")
        # a token whose kid is the legacy weak key, with the universal forgery as its signature
        import base64, hashlib
        kid = b64(hashlib.sha256(IDENTITY_POINT).digest())
        header = b64(json.dumps({"alg": "Ed25519", "typ": "hua-proof-v1", "kid": kid},
                                separators=(",", ":")).encode())
        payload = b64(json.dumps([1, "legacy", "device", "p", "x", b64(bytes(24)), T, T + 1000, b64(b"b")],
                                 separators=(",", ":")).encode())
        sig = b64(bytes.fromhex("58" + "66" * 31) + (1).to_bytes(32, "little"))
        v = restored.verify(header + "." + payload + "." + sig,
                            {"subject": "legacy", "role": "device", "purpose": "p", "audience": "x"}, T)
        self.assertEqual((v.status, v.reason), ("refused", "invalid_signature"))

    def test_weak_keys_in_an_older_trust_export_are_inert(self):
        realm = trust_realm_from_vectors()
        first = VECTORS["trust"]["steps"][0]
        realm.apply_snapshot(first["tokens"], first["now"])
        state = json.loads(json.dumps(realm.export_state()))
        weak = b64(IDENTITY_POINT)
        state["policy"]["a"][0][1] = weak                      # authority-a now holds a weak legacy key
        state["snapshot"]["entries"][0][2] = weak              # control-service row holds a weak legacy key
        restored = TrustRealm.import_state(state)
        step = VECTORS["trust"]["steps"][1]                    # signed by the genuine control-service key
        v = restored.verify_managed(step["token"], step["expected"], step["now"])
        self.assertEqual((v.status, v.reason), ("not_established", "unknown_signer"))
        v = restored.apply_snapshot(VECTORS["trust"]["steps"][3]["tokens"], VECTORS["trust"]["steps"][3]["now"])
        self.assertEqual((v.status, v.reason), ("refused", "unapproved_authority"))


class ManagedSigning(unittest.TestCase):
    def test_managed_packet_signed_here_is_accepted(self):
        realm = trust_realm_from_vectors()
        first = VECTORS["trust"]["steps"][0]
        realm.apply_snapshot(first["tokens"], first["now"])
        token = sign_managed_packet(seeded("control-service"), realm="conformance-realm", audience="machine-17",
                                    purpose="command", body=b"start", now=T + 100)
        v = realm.verify_managed(token, {"subject": "control-service", "role": "service", "purpose": "command",
                                         "audience": "machine-17"}, T + 100)
        self.assertEqual((v.status, v.reason, v.proof.audience), ("accepted", "verified_with_fresh_trust", "machine-17"))


class Journal(unittest.TestCase):
    """The traceability journal exported by the reference is verified here with the same three states."""

    VECTORS = json.loads((LIBRARY / "vectors" / "journal-v1.json").read_text(encoding="utf-8"))

    def test_every_reference_case_gets_the_same_verdict(self):
        from hua_proof.journal import verify_journal_export
        cases = self.VECTORS["cases"]
        self.assertGreaterEqual(len(cases), 31)
        seen = set()
        for case in cases:
            key = canonical_b64(case["publicKey"], 32, 32) if case["publicKey"] else None
            got = verify_journal_export(copy.deepcopy(case["export"]), case["checkpoint"], key)
            self.assertEqual(got, case["expected"], case["name"])
            seen.add(got["status"] + " " + got["reason"])
        for state in ("intact matches_checkpoint", "not_evaluated no_checkpoint", "not_evaluated checkpoint_signature_invalid",
                      "not_evaluated checkpoint_before_retained_history", "broken line_altered", "broken sequence_gap",
                      "broken chain_link_mismatch", "broken time_reversed", "broken line_malformed", "broken head_mismatch",
                      "broken genesis_mismatch", "broken checkpoint_mismatch", "broken truncated_after_checkpoint",
                      "broken checkpoint_for_another_journal"):
            self.assertIn(state, seen)

    def test_invalid_exports_raise(self):
        from hua_proof.journal import verify_journal_export
        self.assertGreaterEqual(len(self.VECTORS["invalid"]), 5)
        for case in self.VECTORS["invalid"]:
            with self.assertRaises(InputError, msg=case["name"]):
                verify_journal_export(case["export"])

    def test_checkpoint_is_read_strictly(self):
        from hua_proof.journal import read_checkpoint
        point = self.VECTORS["checkpoint"]
        seen = read_checkpoint(point["token"])
        self.assertEqual({k: seen[k] for k in point["fields"]}, point["fields"])
        h, p, s = point["token"].split(".")
        for bad in (h + "." + p, h + "." + p + "." + s + "A", "." + p + "." + s, 7, None,
                    h + "." + b64(b"[1]") + "." + s):
            with self.assertRaises(InputError):
                read_checkpoint(bad)


if __name__ == "__main__":
    unittest.main()
