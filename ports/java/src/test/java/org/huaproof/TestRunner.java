package org.huaproof;

import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Plain test runner (no JUnit): replays the 91 conformance cases, then the port's own checks.
 * Exits with status 1 on any failure. Usage: TestRunner [path/to/conformance-v1.json]
 */
public final class TestRunner {
    static int ok, ko;
    static final long T = 1_800_000_000_000L;
    static final String ALPHABET = "AZaz09-_.=+/é\"{}~ ";

    static void check(boolean cond, String label) {
        if (cond) ok++; else ko++;
        System.out.println((cond ? "OK    " : "FAIL  ") + label);
    }

    interface Action { void run() throws Exception; }

    static void throwsType(Class<? extends Throwable> type, Action a, String label) {
        try { a.run(); check(false, label + " (no exception)"); }
        catch (Throwable t) { check(type.isInstance(t), label + " (" + t.getClass().getSimpleName() + ": " + t.getMessage() + ")"); }
    }

    static Path vectorsPath(String[] args) {
        return Paths.get(args.length > 0 ? args[0] : "../../library/vectors/conformance-v1.json");
    }

    public static void main(String[] args) throws Exception {
        ConformanceSuite suite = new ConformanceSuite(vectorsPath(args));
        System.out.println("=== Conformance: replay of " + vectorsPath(args));
        suite.run();
        int total = suite.passed + suite.failed;
        System.out.println("Conformance: " + suite.passed + " passed, " + suite.failed + " failed, out of " + total + " cases.");
        int want = suite.expectedTotal();
        check(want == 91 && total == want && suite.failed == 0, "all " + want + " conformance cases pass (91 required)");

        System.out.println("=== Port-specific tests");
        Map<?, ?> ed = ConformanceSuite.map(suite.vectors.get("ed25519"));
        List<?> ids = ConformanceSuite.list(ed.get("identities"));
        List<?> cases = ConformanceSuite.list(ed.get("verification"));
        Map<?, ?> firstDelivery = ConformanceSuite.map(cases.get(16));
        String good = ConformanceSuite.s(firstDelivery.get("token"));
        Expected ctx = ConformanceSuite.expected(firstDelivery.get("expected"));
        Ed25519Identity issuer = ConformanceSuite.identity(ConformanceSuite.map(ids.get(0)));

        // export -> import keeps the replay refusal (verifier)
        String exported = suite.verifier.exportState();
        Verifier restored = Verifier.importState(exported);
        check(restored.exportState().equals(exported), "verifier export stable after import");
        Verdict replay = restored.verify(good, ctx, T + 2);
        check("refused".equals(replay.status) && "already_received".equals(replay.reason),
            "after export then import, the replay is still refused (" + replay + ")");
        check(exported.indexOf("seed") < 0, "the export contains no private seed");

        // export -> import keeps the replay refusal (trust realm)
        TrustRealm r1 = freshRealm(suite);
        Map<?, ?> trust = ConformanceSuite.map(suite.vectors.get("trust"));
        List<?> steps = ConformanceSuite.list(trust.get("steps"));
        List<String> firstTokens = new ArrayList<>();
        for (Object t : ConformanceSuite.list(ConformanceSuite.map(steps.get(0)).get("tokens"))) firstTokens.add((String) t);
        Verdict applied = r1.applySnapshot(firstTokens, T + 100);
        check("trust_updated".equals(applied.reason) && applied.sequence == 1L, "first snapshot applied to a fresh realm (" + applied + ")");
        Map<?, ?> pkt = ConformanceSuite.map(steps.get(1));
        Verdict a1 = r1.verifyManaged((String) pkt.get("token"), ConformanceSuite.expected(pkt.get("expected")), T + 100);
        check(a1.isAccepted() && "machine-17".equals(a1.proof.audience), "managed packet accepted, audience reported in plain text (" + a1 + ")");
        String rx = r1.exportState();
        TrustRealm r2 = TrustRealm.importState(rx);
        check(r2.exportState().equals(rx), "realm export stable after import");
        Verdict a2 = r2.verifyManaged((String) pkt.get("token"), ConformanceSuite.expected(pkt.get("expected")), T + 100);
        check("refused/already_received".equals(a2.toString()), "reimported realm: replay refused (" + a2 + ")");
        Verdict again = r2.applySnapshot(firstTokens, T + 101);
        check("accepted/trust_already_current".equals(again.toString()), "reimported realm: history kept (" + again + ")");

        // replaying the whole trust sequence on a realm exported/imported after every step gives the same verdicts
        TrustRealm roll = freshRealm(suite);
        int same = 0;
        for (Object o : steps) {
            Map<?, ?> c = ConformanceSuite.map(o);
            roll = TrustRealm.importState(roll.exportState());
            Verdict v;
            if ("apply".equals(c.get("kind"))) {
                List<String> tk = new ArrayList<>();
                for (Object t : ConformanceSuite.list(c.get("tokens"))) tk.add((String) t);
                v = roll.applySnapshot(tk, (Long) c.get("now"));
            } else v = roll.verifyManaged((String) c.get("token"), ConformanceSuite.expected(c.get("expected")), (Long) c.get("now"));
            if (v.status.equals(c.get("status")) && v.reason.equals(c.get("reason"))) same++;
        }
        check(same == steps.size(), "the 21 trust steps give the same verdicts with export/import between every step (" + same + "/" + steps.size() + ")");

        // clock: 30 000 ms back is evaluated at the last time, 30 001 ms back throws, and nothing changes
        Verifier clockV = new Verifier();
        clockV.pin(issuer.id, issuer.role, issuer.publicKey(), true);
        String t1 = issuer.sign("door-command", "lock-17", "a".getBytes(StandardCharsets.UTF_8), T, 60_000, null);
        check(clockV.verify(t1, ctx, T + 10_000).isAccepted(), "clock: first decision accepted");
        String t2 = issuer.sign("door-command", "lock-17", "b".getBytes(StandardCharsets.UTF_8), T, 60_000, null);
        Verdict back = clockV.verify(t2, ctx, T + 10_000 - 30_000);
        check(back.isAccepted() && clockV.lastSeen() == T + 10_000, "clock: a 30,000 ms step back is evaluated at the last time seen");
        throwsType(IllegalStateException.class, () -> clockV.verify(t2, ctx, T + 10_000 - 30_001), "clock: a 30,001 ms step back throws");
        check(clockV.lastSeen() == T + 10_000, "clock: nothing changed after the step back was refused");
        String t3 = issuer.sign("door-command", "lock-17", "c".getBytes(StandardCharsets.UTF_8), T, 1_000, null);
        Verdict stale = clockV.verify(t3, ctx, T - 5_000);
        check("refused/outside_validity_window".equals(stale.toString()), "clock: a step back never makes an expired proof valid (" + stale + ")");
        TrustRealm clockR = freshRealm(suite);
        clockR.applySnapshot(firstTokens, T + 100_000);
        throwsType(IllegalStateException.class, () -> clockR.applySnapshot(firstTokens, T + 100_000 - 30_001), "realm clock: a 30,001 ms step back throws");
        throwsType(IllegalStateException.class, () -> Verifier.importState(clockV.exportState()).verify(t2, ctx, T + 10_000 - 30_001),
            "clock restored by import: the 30,001 ms step back still throws");

        // deterministic signing
        String d1 = issuer.sign("door-command", "lock-17", new byte[] {1, 2, 3}, T, 60_000, "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEB");
        String d2 = issuer.sign("door-command", "lock-17", new byte[] {1, 2, 3}, T, 60_000, "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEB");
        check(d1.equals(d2), "deterministic Ed25519 signature");
        Ed25519Identity fresh = Ed25519Identity.generate("fresh-device", "device");
        Ed25519Identity again2 = Ed25519Identity.fromSeed("fresh-device", "device", fresh.exportSeed());
        check(again2.kid().equals(fresh.kid()), "Ed25519 identity generated then rebuilt from its seed");

        // ML-DSA-65: fresh key, sizes, verification, tampering, seed round trip, stateful replay
        MlDsa65Identity pq = MlDsa65Identity.generate("port-pq", "service");
        check(pq.publicKeySpki().length == 1974, "ML-DSA-65: 1,974-byte SPKI");
        String pt = pq.sign("door-command", "lock-17", "open".getBytes(StandardCharsets.UTF_8), T, 60_000);
        byte[] sig = java.util.Base64.getUrlDecoder().decode(pt.substring(pt.lastIndexOf('.') + 1));
        check(sig.length == 3309, "ML-DSA-65: 3,309-byte signature");
        Expected pqCtx = new Expected("port-pq", "service", "door-command", "lock-17");
        MlDsa65.Pin pin = pq.pin();
        check(MlDsa65.verify(pt, k -> k.equals(pin.kid) ? pin : null, pqCtx, T).isAccepted(), "ML-DSA-65: port proof accepted by the port");
        String tampered = pt.substring(0, pt.length() - 4) + (pt.endsWith("AAAA") ? "BBBB" : "AAAA");
        check(!MlDsa65.verify(tampered, k -> k.equals(pin.kid) ? pin : null, pqCtx, T).isAccepted(), "ML-DSA-65: tampered proof refused");
        MlDsa65Identity pq2 = MlDsa65Identity.fromSeed("port-pq", "service", pq.exportSeed());
        check(pq2.kid().equals(pq.kid()), "ML-DSA-65: identity rebuilt from its seed");
        Verifier pqV = new Verifier();
        pqV.pinMlDsa65("port-pq", "service", pq.publicKeySpki(), true);
        check(pqV.verifyMlDsa65(pt, pqCtx, T).isAccepted(), "stateful ML-DSA-65: first presentation accepted");
        check("refused/already_received".equals(pqV.verifyMlDsa65(pt, pqCtx, T + 1).toString()), "stateful ML-DSA-65: replay refused");
        Verifier pqV2 = Verifier.importState(pqV.exportState());
        check("refused/already_received".equals(pqV2.verifyMlDsa65(pt, pqCtx, T + 2).toString()), "ML-DSA-65: replay refused after export/import");

        // Profile 3 (RFC 10073 composite): the official vector of the RFC, then a port key and each altered half
        Map<?, ?> rfc = ConformanceSuite.map(Json.parse(new String(java.nio.file.Files.readAllBytes(vectorsPath(args).toAbsolutePath()
            .getParent().getParent().resolve("test/vectors-real/rfc10073/mldsa65-ed25519.json")), StandardCharsets.UTF_8)));
        java.util.Base64.Decoder std = java.util.Base64.getDecoder();
        byte[] rm = std.decode((String) rfc.get("message")), rctx = std.decode((String) rfc.get("context"));
        byte[] rpk = std.decode((String) rfc.get("publicKey")), rsk = std.decode((String) rfc.get("privateKey"));
        byte[] rs = std.decode((String) rfc.get("signature")), rsc = std.decode((String) rfc.get("signatureWithContext"));
        Composite.PublicKey rkey = Composite.publicKeyFromBytes(rpk);
        check(Composite.verifySignature(rkey, rm, rs, new byte[0]), "RFC 10073 vector: signature over the empty context verifies");
        check(Composite.verifySignature(rkey, rm, rsc, rctx), "RFC 10073 vector: signature over the given context verifies");
        check(!Composite.verifySignature(rkey, rm, rs, rctx) && !Composite.verifySignature(rkey, rm, rsc, new byte[0]),
            "RFC 10073 vector: a signature never verifies under the other context");
        check(!Composite.verifySignature(rkey, rm, rs, Composite.CONTEXT), "RFC 10073 vector: the profile context is not the empty one");
        Composite.Identity rid = Composite.Identity.fromPrivateKey("rfc-vector", "service", rsk);
        check(java.util.Arrays.equals(rid.publicKey().bytes(), rpk), "RFC 10073 vector: the RFC private key gives the RFC public key");
        check(java.util.Arrays.equals(rid.exportPrivateKey(), rsk), "RFC 10073 vector: the private key is kept in the RFC form");
        Composite.Identity both = Composite.Identity.generate("agent-a", "agent");
        Composite.Pin bothPin = both.pin();
        Expected bothCtx = new Expected("agent-a", "agent", "order", "shop");
        String ct = both.sign("order", "shop", new byte[] {1}, T, 60_000);
        check(Composite.verify(ct, k -> k.equals(bothPin.kid) ? bothPin : null, bothCtx, T).isAccepted(), "profile 3: port proof accepted by the port");
        String cp = ct.substring(0, ct.lastIndexOf('.') + 1);
        byte[] csig = java.util.Base64.getUrlDecoder().decode(ct.substring(ct.lastIndexOf('.') + 1));
        for (int at : new int[] {0, Composite.ML_SIG - 1, Composite.ML_SIG, Composite.SIGNATURE_BYTES - 1}) {
            byte[] bad = csig.clone();
            bad[at] ^= 1;
            check("refused/invalid_signature".equals(Composite.verify(cp + Codec.b64(bad), k -> k.equals(bothPin.kid) ? bothPin : null, bothCtx, T).toString()),
                "profile 3: one altered byte at " + at + " refused (invalid_signature)");
        }
        throwsType(IllegalArgumentException.class, () -> Composite.Identity.fromPrivateKey("x", "agent", new byte[63]),
            "profile 3: a 63-byte private key is refused");

        // hostile inputs never throw, misuse throws IllegalArgumentException
        Random rnd = new Random(42);
        boolean neverThrew = true;
        int refusedCount = 0;
        List<String> hostile = new ArrayList<>(Arrays.asList(null, "", ".", "..", "...", "a.b.c", good + ".", good.replace('.', ','),
            "eyJ9.e30.AA", "e30.e30.e30", good.substring(0, good.length() - 1)));
        for (int k = 0; k < 400; k++) {
            char[] c = good.toCharArray();
            for (int m = 0; m < 1 + rnd.nextInt(4); m++) c[rnd.nextInt(c.length)] = ALPHABET.charAt(rnd.nextInt(ALPHABET.length()));
            hostile.add(new String(c));
        }
        Verifier hv = Verifier.importState(suite.verifier.exportState());
        for (String h : hostile) {
            try {
                Verdict v = hv.verify(h, ctx, T + 2);
                if (!v.isAccepted()) refusedCount++;
                MlDsa65.verify(h, k -> null, ctx, T);
                suite.realm.verifyManaged(h, ctx, T + 400_000);
                suite.realm.applySnapshot(Arrays.asList(h, h), T + 400_000);
            } catch (RuntimeException e) { neverThrew = false; System.out.println("  exception on " + h + ": " + e); }
        }
        check(neverThrew, "hostile tokens (" + hostile.size() + "): no exception, always a verdict");
        check(refusedCount == hostile.size(), "hostile tokens: none accepted");
        throwsType(IllegalArgumentException.class, () -> hv.verify(good, new Expected("bad id!", "service", "p", "a"), T), "misuse: invalid expected identifier");
        throwsType(IllegalArgumentException.class, () -> hv.verify(good, new Expected("a", "admin", "p", "a"), T), "misuse: invalid expected role");
        throwsType(IllegalArgumentException.class, () -> hv.verify(good, ctx, -1), "misuse: negative time");
        throwsType(IllegalArgumentException.class, () -> hv.verify(good, null, T), "misuse: expected values missing");
        throwsType(IllegalArgumentException.class, () -> issuer.sign("p", "a", new byte[0], T, 1000, null), "misuse: empty body refused at signing");
        throwsType(IllegalArgumentException.class, () -> issuer.sign("p", "a", new byte[1], T, 86_400_001, null), "misuse: lifetime beyond 24 h refused");
        throwsType(IllegalArgumentException.class, () -> TrustRealm.managedAudience("realm", "bad audience"), "misuse: invalid managed audience");
        throwsType(IllegalArgumentException.class, () -> Verifier.importState("{\"format\":\"hua-proof-java-verifier-v1\",\"pins\":[],\"mldsa65Pins\":[],\"clock\":1.5,\"receipts\":[]}"),
            "import: fractional number refused");

        // weak Ed25519 keys never enter: pins, rotation, authorities, imports
        byte[] identityPoint = new byte[32]; identityPoint[0] = 1;
        throwsType(IllegalArgumentException.class, () -> new Verifier().pin("x", "device", identityPoint, true), "weak key: pinning refused");
        throwsType(IllegalArgumentException.class, () -> clockV.rotate(issuer.id, identityPoint), "weak key: rotation refused");
        throwsType(IllegalArgumentException.class, () -> new TrustRealm("r", Arrays.asList(new TrustRealm.Authority("a", identityPoint)), 1, 900_000, 1),
            "weak key: authority refused");
        String oldExport = "{\"format\":\"hua-proof-java-verifier-v1\",\"pins\":[[\"x\",\"device\",\"AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\",true]],\"mldsa65Pins\":[],\"clock\":null,\"receipts\":[]}";
        throwsType(IllegalArgumentException.class, () -> Verifier.importState(oldExport), "weak key inherited from an old export: never recognized");
        String realmExport = r1.exportState();
        String bankKey = (String) ConformanceSuite.list(ConformanceSuite.list(ConformanceSuite.map(trustSnapshotOf(realmExport)).get("entries")).get(0)).get(2);
        String poisoned = realmExport.replace(bankKey, "AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
        throwsType(IllegalArgumentException.class, () -> TrustRealm.importState(poisoned), "weak key in an imported trust state: never recognized");
        int strong = 0;
        for (Object o : ids) if (Codec.isStrongEd25519(ConformanceSuite.b64(ConformanceSuite.map(o).get("publicKey")))) strong++;
        check(strong == ids.size(), "genuine vector keys all admitted (" + strong + "/" + ids.size() + ")");

        // strict JSON writer reproduces JSON.stringify for the shapes used
        check("[1,\"a\",null,9007199254740991]".equals(Json.stringify(Json.list(1L, "a", Json.NULL, Json.MAX_SAFE))), "JSON: compact serialization like JSON.stringify");
        check("\"\\u0001\\n\\\"\\\\\\ud800é\"".equals(Json.stringify("\u0001\n\"\\\ud800é")), "JSON: escapes identical to JSON.stringify");
        throwsType(IllegalArgumentException.class, () -> Json.parse("9007199254740992"), "JSON: unsafe integer refused");
        throwsType(IllegalArgumentException.class, () -> Json.parse("1e3"), "JSON: exponent refused");
        throwsType(IllegalArgumentException.class, () -> Json.parse("{\"a\":1,\"a\":2}"), "JSON: duplicate key refused");

        // thread safety: the same proof presented concurrently is accepted exactly once
        Verifier cv = new Verifier();
        cv.pin(issuer.id, issuer.role, issuer.publicKey(), true);
        String once = issuer.sign("door-command", "lock-17", "x".getBytes(StandardCharsets.UTF_8), T, 60_000, null);
        AtomicInteger accepted = new AtomicInteger();
        CountDownLatch go = new CountDownLatch(1), done = new CountDownLatch(16);
        for (int k = 0; k < 16; k++) new Thread(() -> {
            try { go.await(); if (cv.verify(once, ctx, T + 1).isAccepted()) accepted.incrementAndGet(); }
            catch (InterruptedException ignored) { Thread.currentThread().interrupt(); }
            finally { done.countDown(); }
        }).start();
        go.countDown();
        done.await();
        check(accepted.get() == 1, "concurrency: 16 simultaneous presentations, exactly one accepted (" + accepted.get() + ")");

        // optional differential cases produced by the reference (see tools/differential.mjs)
        journal(vectorsPath(args).resolveSibling("journal-v1.json"));
        if (args.length > 1) Differential.run(Paths.get(args[1]));

        System.out.println("=== Summary: " + ok + " checks passed, " + ko + " failed (conformance: " + suite.passed + "/" + total + ")");
        if (!suite.failures.isEmpty()) for (String f : suite.failures) System.out.println("  " + f);
        System.exit(ko == 0 && suite.failed == 0 ? 0 : 1);
    }

    static Object trustSnapshotOf(String export) { return ((Map<?, ?>) Json.parse(export)).get("snapshot"); }

    static TrustRealm freshRealm(ConformanceSuite suite) { return suite.newRealm(); }

    // ------------------------------------------------------------------ traceability journal

    /** Writes back a value read by the lenient reader, so that each export is handed to the port as JSON text. */
    static void write(Object v, StringBuilder b) {
        if (v instanceof Map) {
            b.append('{');
            String sep = "";
            for (Map.Entry<?, ?> e : ((Map<?, ?>) v).entrySet()) {
                b.append(sep).append(Json.stringify(e.getKey())).append(':');
                write(e.getValue(), b);
                sep = ",";
            }
            b.append('}');
        } else if (v instanceof List) {
            b.append('[');
            String sep = "";
            for (Object x : (List<?>) v) { b.append(sep); write(x, b); sep = ","; }
            b.append(']');
        } else if (v instanceof Double) {
            double d = (Double) v;
            if (Math.rint(d) == d && Math.abs(d) <= (double) Json.MAX_SAFE) b.append((long) d); else b.append(d);
        } else b.append(Json.stringify(v));
    }
    static String text(Object v) { StringBuilder b = new StringBuilder(); write(v, b); return b.toString(); }
    static Long number(Object v) { return v instanceof Double ? Long.valueOf((long) (double) (Double) v) : null; }
    static String word(Object v) { return v instanceof String ? (String) v : null; }

    /** The journal exported by the reference is verified here with the same three states. */
    static void journal(Path path) throws Exception {
        System.out.println("=== Traceability journal: replay of " + path);
        Map<?, ?> vectors = ConformanceSuite.map(Json.parseLenient(new String(java.nio.file.Files.readAllBytes(path), StandardCharsets.UTF_8)));
        List<?> cases = ConformanceSuite.list(vectors.get("cases"));
        java.util.Set<String> seen = new java.util.HashSet<>();
        int same = 0;
        for (Object o : cases) {
            Map<?, ?> c = ConformanceSuite.map(o);
            Map<?, ?> e = ConformanceSuite.map(c.get("expected"));
            byte[] key = c.get("publicKey") instanceof String ? java.util.Base64.getUrlDecoder().decode((String) c.get("publicKey")) : null;
            Journal.State want = new Journal.State(word(e.get("status")), word(e.get("reason")), number(e.get("seq")), number(e.get("entries")),
                number(e.get("head")), number(e.get("sealedThrough")), word(e.get("signer")));
            Journal.State got = Journal.verifyExport(text(c.get("export")), word(c.get("checkpoint")), key);
            if (want.equals(got)) same++; else System.out.println("FAIL  journal case " + c.get("name") + ": got " + got + ", want " + want);
            seen.add(got.status + " " + got.reason);
        }
        check(cases.size() >= 31 && same == cases.size(), "journal: the " + cases.size() + " reference cases get the same verdict (" + same + "/" + cases.size() + ")");
        List<String> states = Arrays.asList("intact matches_checkpoint", "not_evaluated no_checkpoint", "not_evaluated checkpoint_signature_invalid",
            "not_evaluated checkpoint_before_retained_history", "broken line_altered", "broken sequence_gap", "broken chain_link_mismatch",
            "broken time_reversed", "broken line_malformed", "broken head_mismatch", "broken genesis_mismatch", "broken checkpoint_mismatch",
            "broken truncated_after_checkpoint", "broken checkpoint_for_another_journal");
        check(seen.containsAll(states), "journal: the " + states.size() + " possible outcomes were all seen");

        List<?> invalid = ConformanceSuite.list(vectors.get("invalid"));
        check(invalid.size() >= 5, "journal: at least 5 invalid exports in the vectors (" + invalid.size() + ")");
        for (Object o : invalid) {
            Map<?, ?> c = ConformanceSuite.map(o);
            throwsType(IllegalArgumentException.class, () -> Journal.verifyExport(text(c.get("export"))), "journal: invalid export refused, " + c.get("name"));
        }
        throwsType(IllegalArgumentException.class, () -> Journal.verifyExport("{"), "journal: truncated JSON refused");
        throwsType(IllegalArgumentException.class, () -> Journal.verifyExport(null), "journal: absent export refused");

        Map<?, ?> cp = ConformanceSuite.map(vectors.get("checkpoint"));
        String token = word(cp.get("token"));
        Map<?, ?> f = ConformanceSuite.map(cp.get("fields"));
        Journal.Checkpoint read = Journal.readCheckpoint(token);
        check(read != null && read.id.equals(f.get("id")) && read.seq == number(f.get("seq")) && read.hash.equals(f.get("hash"))
            && read.at == number(f.get("at")) && read.signer.equals(f.get("signer")) && read.kid.equals(f.get("kid")), "journal: checkpoint read (" + read + ")");
        String[] parts = token.split("\\.");
        String shortPayload = java.util.Base64.getUrlEncoder().withoutPadding().encodeToString("[1]".getBytes(StandardCharsets.UTF_8));
        int refused = 0;
        List<String> bad = Arrays.asList("", "a.b", token + "A", token.substring(1), token + ".x", parts[0] + "." + shortPayload + "." + parts[2], null);
        for (String t : bad) if (Journal.readCheckpoint(t) == null) refused++;
        check(refused == bad.size(), "journal: " + bad.size() + " malformed checkpoints refused (" + refused + "/" + bad.size() + ")");
    }
}
