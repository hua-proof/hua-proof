package org.huaproof;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Writes out/port-output.json in the format of ports/CONTRACT.md, for library/tools/verify-port-output.mjs.
 * The conformance counts are those of a real replay, never typed in. No private key is written or printed.
 * Usage: PortOutput [vectors.json] [out.json]
 */
public final class PortOutput {
    public static void main(String[] args) throws Exception {
        Path vectors = TestRunner.vectorsPath(args);
        Path outFile = Paths.get(args.length > 1 ? args[1] : "out/port-output.json");
        ConformanceSuite suite = new ConformanceSuite(vectors);
        suite.run();

        final long T = 1_800_000_000_000L;
        MlDsa65Identity pq = MlDsa65Identity.generate("port-pq", "service");
        String pqToken = pq.sign("door-command", "lock-17", "open:gate-2".getBytes(StandardCharsets.UTF_8), T, 300_000);
        Map<String, Object> pqExpected = expected("port-pq", "service", "door-command", "lock-17");

        // Profile-3 proof (one proof, two signatures) from a fresh port key, checked here before it is written.
        Composite.Identity both = Composite.Identity.generate("port-composite", "service");
        String cToken = both.sign("door-command", "lock-17", "open:gate-2".getBytes(StandardCharsets.UTF_8), T, 300_000);
        Composite.Pin cPin = both.pin();
        Verdict cCheck = Composite.verify(cToken, k -> k.equals(cPin.kid) ? cPin : null,
            new Expected("port-composite", "service", "door-command", "lock-17"), T);
        System.out.println("profile-3 self-check: " + cCheck);

        Map<?, ?> trust = ConformanceSuite.map(suite.vectors.get("trust"));
        Ed25519Identity control = null;
        for (Object o : ConformanceSuite.list(trust.get("identities")))
            if ("control-service".equals(ConformanceSuite.map(o).get("id"))) control = ConformanceSuite.identity(ConformanceSuite.map(o));
        if (control == null || !"service".equals(control.role)) throw new IllegalStateException("control-service identity missing");
        String managed = control.signManaged((String) trust.get("realm"), "machine-17", "command",
            "start:port-java".getBytes(StandardCharsets.UTF_8), T + 100, 300_000, null);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("language", "java");
        Map<String, Object> conf = new LinkedHashMap<>();
        conf.put("passed", (long) suite.passed);
        conf.put("failed", (long) suite.failed);
        out.put("conformance", conf);
        Map<String, Object> ed = new LinkedHashMap<>();
        ed.put("signing", new java.util.ArrayList<Object>(suite.signingTokens));
        out.put("ed25519", ed);
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", pq.id);
        m.put("role", pq.role);
        m.put("publicKey", pq.publicKeyB64());
        m.put("token", pqToken);
        m.put("expected", pqExpected);
        m.put("now", T);
        out.put("mldsa65", m);
        Map<String, Object> c = new LinkedHashMap<>();
        c.put("id", both.id);
        c.put("role", both.role);
        c.put("publicKey", both.publicKey().b64());
        c.put("token", cToken);
        c.put("expected", expected("port-composite", "service", "door-command", "lock-17"));
        c.put("now", T);
        out.put("composite", c);
        Map<String, Object> g = new LinkedHashMap<>();
        g.put("token", managed);
        g.put("expected", expected("control-service", "service", "command", "machine-17"));
        g.put("now", T + 100);
        out.put("managed", g);

        if (outFile.getParent() != null) Files.createDirectories(outFile.getParent());
        Path tmp = outFile.resolveSibling(outFile.getFileName() + ".tmp");
        Files.write(tmp, (Json.stringify(out) + "\n").getBytes(StandardCharsets.UTF_8));
        Files.move(tmp, outFile, java.nio.file.StandardCopyOption.REPLACE_EXISTING, java.nio.file.StandardCopyOption.ATOMIC_MOVE);
        System.out.println("port-output written: " + outFile.toAbsolutePath() + " (conformance " + suite.passed + " passed, " + suite.failed + " failed)");
        System.exit(suite.failed == 0 && suite.passed == suite.expectedTotal() && suite.passed == 91 && cCheck.isAccepted() ? 0 : 1);
    }

    static Map<String, Object> expected(String subject, String role, String purpose, String audience) {
        Map<String, Object> e = new LinkedHashMap<>();
        e.put("subject", subject);
        e.put("role", role);
        e.put("purpose", purpose);
        e.put("audience", audience);
        return e;
    }
}
