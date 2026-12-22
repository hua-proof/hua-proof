package org.huaproof;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * Replays the differential cases produced by tools/differential.mjs (verdicts computed by the reference on
 * hostile and edge-case inputs). Every status and reason must match.
 */
final class Differential {
    private Differential() {}

    static void run(Path file) throws Exception {
        System.out.println("=== Differential cases computed by the reference: " + file);
        Map<?, ?> d = (Map<?, ?>) Json.parse(new String(Files.readAllBytes(file), StandardCharsets.UTF_8));
        ConformanceSuite vec = new ConformanceSuite(TestRunner.vectorsPath(new String[0]));
        Map<?, ?> ed = ConformanceSuite.map(vec.vectors.get("ed25519"));
        List<?> ids = ConformanceSuite.list(ed.get("identities"));

        Verifier v = new Verifier();
        for (int k = 0; k < 3; k++) {
            Map<?, ?> x = ConformanceSuite.map(ids.get(k));
            v.pin((String) x.get("id"), (String) x.get("role"), ConformanceSuite.b64(x.get("publicKey")), true);
        }
        v.revoke("old-device");
        int[] tally = new int[2];
        for (Object o : ConformanceSuite.list(d.get("v1"))) {
            Map<?, ?> c = ConformanceSuite.map(o);
            compare(tally, "v1", c, v.verify((String) c.get("token"), ConformanceSuite.expected(c.get("expected")), (Long) c.get("now")));
        }
        for (Object o : ConformanceSuite.list(d.get("trust"))) {
            Map<?, ?> c = ConformanceSuite.map(o);
            TrustRealm r = TestRunner.freshRealm(vec);
            List<String> tokens = new ArrayList<>();
            for (Object t : ConformanceSuite.list(c.get("tokens"))) tokens.add((String) t);
            compare(tally, "trust", c, r.applySnapshot(tokens, (Long) c.get("now")));
        }
        TrustRealm m = TestRunner.freshRealm(vec);
        List<String> first = new ArrayList<>();
        Map<?, ?> trust = ConformanceSuite.map(vec.vectors.get("trust"));
        for (Object t : ConformanceSuite.list(ConformanceSuite.map(ConformanceSuite.list(trust.get("steps")).get(0)).get("tokens"))) first.add((String) t);
        m.applySnapshot(first, 1_800_000_000_100L);
        for (Object o : ConformanceSuite.list(d.get("managed"))) {
            Map<?, ?> c = ConformanceSuite.map(o);
            compare(tally, "managed", c, m.verifyManaged((String) c.get("token"), ConformanceSuite.expected(c.get("expected")), (Long) c.get("now")));
        }
        Map<?, ?> pinData = ConformanceSuite.map(ConformanceSuite.list(ConformanceSuite.map(vec.vectors.get("mldsa65")).get("pins")).get(0));
        MlDsa65.Pin pin = new MlDsa65.Pin((String) pinData.get("id"), (String) pinData.get("role"), (String) pinData.get("publicKey"));
        for (Object o : ConformanceSuite.list(d.get("pq"))) {
            Map<?, ?> c = ConformanceSuite.map(o);
            compare(tally, "pq", c, MlDsa65.verify((String) c.get("token"), k -> k.equals(pin.kid) ? pin : null,
                ConformanceSuite.expected(c.get("expected")), (Long) c.get("now")));
        }
        TestRunner.check(tally[1] == 0, "differential cases: " + tally[0] + " identical to the reference, " + tally[1] + " different");
    }

    private static void compare(int[] tally, String group, Map<?, ?> c, Verdict got) {
        boolean same = got.status.equals(c.get("status")) && got.reason.equals(c.get("reason"));
        tally[same ? 0 : 1]++;
        if (!same) {
            Object t = c.containsKey("token") ? c.get("token") : c.get("tokens");
            String shown = String.valueOf(t);
            if (shown.length() > 160) shown = shown.substring(0, 160) + "…";
            System.out.println("FAIL differential " + group + ": reference " + c.get("status") + "/" + c.get("reason") + ", port " + got + " — " + shown);
        }
    }

    public static void main(String[] args) throws Exception {
        run(Paths.get(args[0]));
        System.exit(TestRunner.ko == 0 ? 0 : 1);
    }
}
