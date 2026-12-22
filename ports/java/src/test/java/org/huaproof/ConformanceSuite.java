package org.huaproof;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/** Replays every case of library/vectors/conformance-v1.json (produced by the reference implementation). */
final class ConformanceSuite {
    final Map<?, ?> vectors;
    int passed, failed;
    final List<String> signingTokens = new ArrayList<>();
    final List<String> failures = new ArrayList<>();
    /** Shared objects kept after the replay for further tests. */
    Verifier verifier;
    TrustRealm realm;

    ConformanceSuite(Path file) throws IOException {
        long size = Files.size(file);
        if (size > 8_000_000) throw new IOException("vector file unexpectedly large");
        Object root = Json.parse(new String(Files.readAllBytes(file), StandardCharsets.UTF_8));
        this.vectors = (Map<?, ?>) root;
    }

    static Map<?, ?> map(Object o) { return (Map<?, ?>) o; }
    static List<?> list(Object o) { return (List<?>) o; }
    static String s(Object o) { return (String) o; }
    static long n(Object o) { return (Long) o; }
    static byte[] b64(Object o) { return java.util.Base64.getUrlDecoder().decode(s(o)); }

    /** Number of cases the vector file defines, counted like library/tools/verify-port-output.mjs. */
    int expectedTotal() {
        Map<?, ?> ed = map(vectors.get("ed25519"));
        int weak = vectors.containsKey("weakKeys") ? list(vectors.get("weakKeys")).size() : 0;
        return list(ed.get("signing")).size() + list(ed.get("verification")).size() + list(vectors.get("managedAudience")).size()
            + list(map(vectors.get("trust")).get("steps")).size() + list(map(vectors.get("mldsa65")).get("verification")).size() + 2 * weak
            + (vectors.containsKey("composite")
                ? list(map(vectors.get("composite")).get("verification")).size() + list(map(vectors.get("composite")).get("weakKeys")).size() : 0);
    }

    static Expected expected(Object o) {
        Map<?, ?> e = map(o);
        return new Expected(s(e.get("subject")), s(e.get("role")), s(e.get("purpose")), s(e.get("audience")));
    }

    private void record(String group, int index, String label, String wantStatus, String wantReason, Verdict got) {
        boolean ok = got != null && wantStatus.equals(got.status) && wantReason.equals(got.reason);
        count(ok, group + " #" + index + " " + label + ": expected " + wantStatus + "/" + wantReason + ", got " + got);
    }

    private void count(boolean ok, String line) {
        if (ok) passed++; else { failed++; failures.add(line); }
        System.out.println((ok ? "OK    " : "FAIL  ") + line);
    }

    static Ed25519Identity identity(Map<?, ?> d) {
        Ed25519Identity k = Ed25519Identity.fromSeed(s(d.get("id")), s(d.get("role")), b64(d.get("seed")));
        if (!k.publicKeyB64().equals(d.get("publicKey")) || !k.kid().equals(d.get("kid")))
            throw new IllegalStateException("seed does not give the published key for " + d.get("id"));
        return k;
    }

    void run() {
        Map<?, ?> ed = map(vectors.get("ed25519"));
        List<?> ids = list(ed.get("identities"));

        // 1. deterministic signing
        int i = 0;
        for (Object o : list(ed.get("signing"))) {
            Map<?, ?> c = map(o);
            Map<?, ?> in = map(c.get("input"));
            Ed25519Identity k = null;
            for (Object d : ids) if (map(d).get("id").equals(c.get("signer"))) { k = identity(map(d)); break; }
            String token = k.sign(s(in.get("purpose")), s(in.get("audience")), b64(in.get("body")), n(in.get("now")), n(in.get("ttlMs")), s(in.get("id")));
            signingTokens.add(token);
            count(token.equals(c.get("token")), "ed25519.signing #" + (++i) + " token identical to the reference (signer " + c.get("signer") + ")");
        }

        // 2. verification with one shared verifier: pin issuer, device-a, old-device (never the stranger)
        verifier = new Verifier();
        for (int k = 0; k < 3; k++) {
            Map<?, ?> d = map(ids.get(k));
            verifier.pin(s(d.get("id")), s(d.get("role")), b64(d.get("publicKey")), true);
        }
        for (Object r : list(ed.get("revoked"))) verifier.revoke(s(r));
        i = 0;
        for (Object o : list(ed.get("verification"))) {
            Map<?, ?> c = map(o);
            Verdict v = verifier.verify(s(c.get("token")), expected(c.get("expected")), n(c.get("now")));
            record("ed25519.verification", ++i, s(c.get("label")), s(c.get("status")), s(c.get("reason")), v);
        }

        // 3. managed audience
        i = 0;
        for (Object o : list(vectors.get("managedAudience"))) {
            Map<?, ?> c = map(o);
            String got = TrustRealm.managedAudience(s(c.get("realm")), s(c.get("audience")));
            count(got.equals(c.get("value")), "managedAudience #" + (++i) + " " + c.get("realm") + " / " + c.get("audience"));
        }

        // 4. distributed trust, one realm for all steps
        Map<?, ?> trust = map(vectors.get("trust"));
        realm = newRealm();
        i = 0;
        for (Object o : list(trust.get("steps"))) {
            Map<?, ?> c = map(o);
            Verdict v;
            if ("apply".equals(c.get("kind"))) {
                List<String> tokens = new ArrayList<>();
                for (Object t : list(c.get("tokens"))) tokens.add(s(t));
                v = realm.applySnapshot(tokens, n(c.get("now")));
            } else {
                v = realm.verifyManaged(s(c.get("token")), expected(c.get("expected")), n(c.get("now")));
            }
            record("trust." + c.get("kind"), ++i, s(c.get("label")), s(c.get("status")), s(c.get("reason")), v);
        }

        // 5. ML-DSA-65, stateless with the published pin
        Map<?, ?> pq = map(vectors.get("mldsa65"));
        Map<?, ?> pinData = map(list(pq.get("pins")).get(0));
        MlDsa65.Pin pin = new MlDsa65.Pin(s(pinData.get("id")), s(pinData.get("role")), s(pinData.get("publicKey")));
        if (!pin.kid.equals(pinData.get("kid"))) throw new IllegalStateException("ML-DSA-65 fingerprint differs from the reference");
        i = 0;
        for (Object o : list(pq.get("verification"))) {
            Map<?, ?> c = map(o);
            Verdict v = MlDsa65.verify(s(c.get("token")), kid -> kid.equals(pin.kid) ? pin : null, expected(c.get("expected")), n(c.get("now")));
            record("mldsa65", ++i, s(c.get("label")), s(c.get("status")), s(c.get("reason")), v);
        }

        // 6. weak Ed25519 public keys: pinning must fail, a quorum-signed state listing one gets the reference verdict
        i = 0;
        if (!vectors.containsKey("weakKeys")) { count(false, "weakKeys: section missing from the vector file"); return; }
        for (Object o : list(vectors.get("weakKeys"))) {
            Map<?, ?> c = map(o);
            i++;
            byte[] raw = b64(c.get("publicKey"));
            String outcome;
            try { new Verifier().pin("weak-machine", "installation", raw, true); outcome = "accepted"; }
            catch (IllegalArgumentException e) { outcome = "error"; }
            count(outcome.equals(c.get("pinning")), "weakKeys #" + i + " " + c.get("label") + ": pinning refused (expected " + c.get("pinning") + ", got " + outcome + ")");
            Map<?, ?> t = map(c.get("trust"));
            List<String> tokens = new ArrayList<>();
            for (Object x : list(t.get("tokens"))) tokens.add(s(x));
            Verdict v = newRealm().applySnapshot(tokens, n(t.get("now")));
            record("weakKeys.trust", i, s(c.get("label")), s(t.get("status")), s(t.get("reason")), v);
        }

        // 7. profile 3 (RFC 10073 composite ML-DSA-65 + Ed25519), stateless, then composite keys with a weak
        // Ed25519 half, which must never be pinned. The section is required.
        if (!vectors.containsKey("composite")) { count(false, "composite: section missing from the vector file"); return; }
        Map<?, ?> composite = map(vectors.get("composite"));
        Map<?, ?> cData = map(list(composite.get("pins")).get(0));
        Composite.Pin cpin = new Composite.Pin(s(cData.get("id")), s(cData.get("role")), s(cData.get("publicKey")));
        if (!cpin.kid.equals(cData.get("kid"))) throw new IllegalStateException("composite fingerprint differs from the reference");
        i = 0;
        for (Object o : list(composite.get("verification"))) {
            Map<?, ?> c = map(o);
            Verdict v = Composite.verify(s(c.get("token")), kid -> kid.equals(cpin.kid) ? cpin : null, expected(c.get("expected")), n(c.get("now")));
            record("composite.verification", ++i, s(c.get("label")), s(c.get("status")), s(c.get("reason")), v);
        }
        i = 0;
        for (Object o : list(composite.get("weakKeys"))) {
            Map<?, ?> c = map(o);
            String outcome;
            try { Composite.importPublicKey(s(c.get("publicKey"))); outcome = "accepted"; }
            catch (IllegalArgumentException e) { outcome = "error"; }
            count(outcome.equals(c.get("pinning")), "composite.weakKeys #" + (++i) + " " + c.get("label") + ": pinning refused (expected " + c.get("pinning") + ", got " + outcome + ")");
        }
    }

    TrustRealm newRealm() {
        Map<?, ?> trust = map(vectors.get("trust"));
        Map<?, ?> policy = map(trust.get("policy"));
        List<TrustRealm.Authority> auth = new ArrayList<>();
        for (Object o : list(policy.get("authorities"))) auth.add(new TrustRealm.Authority(s(map(o).get("id")), b64(map(o).get("publicKey"))));
        return new TrustRealm(s(trust.get("realm")), auth, (int) n(policy.get("threshold")), n(policy.get("maxAgeMs")), n(policy.get("minSequence")));
    }
}
