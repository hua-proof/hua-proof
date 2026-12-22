package org.huaproof;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Base64;
import java.util.List;
import java.util.regex.Pattern;

/** Exact rules shared with the reference (identifiers, roles, times, canonical base64url, digests). */
final class Codec {
    private Codec() {}

    static final int MAX_PAYLOAD = 65_536, MAX_PACKET = 120_000;
    static final long MAX_TTL = 86_400_000L;
    static final long SKEW_MS = 30_000L;
    private static final Pattern ID = Pattern.compile("[A-Za-z0-9][A-Za-z0-9._:/@-]{0,127}");
    private static final Pattern B64 = Pattern.compile("[A-Za-z0-9_-]+");
    private static final Base64.Encoder ENC = Base64.getUrlEncoder().withoutPadding();
    private static final Base64.Decoder DEC = Base64.getUrlDecoder();
    private static final SecureRandom RANDOM = new SecureRandom();
    static final List<String> ROLES = Collections.unmodifiableList(Arrays.asList("service", "installation", "device", "agent"));

    /** Malformed data inside a received proof (never escapes to the integrator). */
    static final class Bad extends Exception {
        private static final long serialVersionUID = 1L;
        Bad(String m) { super(m, null, false, false); }
    }

    static boolean isIdentifier(Object x) { return x instanceof String && ID.matcher((String) x).matches(); }
    static boolean isRole(Object x) { return x instanceof String && ROLES.contains(x); }
    static boolean isMillis(Object x) { return x instanceof Long && (Long) x >= 0 && (Long) x <= Json.MAX_SAFE; }

    static String identifier(String x, String label) {
        if (!isIdentifier(x)) throw new IllegalArgumentException("invalid " + label);
        return x;
    }
    static String role(String x) {
        if (!isRole(x)) throw new IllegalArgumentException("invalid role");
        return x;
    }
    static long millis(long x, String label) {
        if (x < 0 || x > Json.MAX_SAFE) throw new IllegalArgumentException("invalid " + label);
        return x;
    }

    static String b64(byte[] b) { return ENC.encodeToString(b); }

    /** canonicalB64(x,min,max) of the reference; returns null when the text is not acceptable. */
    static byte[] canonical(Object x, int min, int max) {
        if (!(x instanceof String)) return null;
        String s = (String) x;
        long limit = ((long) max * 4 + 2) / 3; // Math.ceil(max*4/3)
        if (s.length() > limit || !B64.matcher(s).matches()) return null;
        byte[] b;
        try { b = DEC.decode(s); } catch (IllegalArgumentException e) { return null; }
        if (b.length < min || b.length > max || !b64(b).equals(s)) return null;
        return b;
    }
    static byte[] canonicalOrBad(Object x, int min, int max) throws Bad {
        byte[] b = canonical(x, min, max);
        if (b == null) throw new Bad("invalid base64url");
        return b;
    }
    static byte[] canonicalOrThrow(Object x, int min, int max, String label) {
        byte[] b = canonical(x, min, max);
        if (b == null) throw new IllegalArgumentException("invalid " + label);
        return b;
    }

    static byte[] sha256(byte[] x) {
        try { return MessageDigest.getInstance("SHA-256").digest(x); }
        catch (NoSuchAlgorithmException e) { throw new IllegalStateException(e); }
    }
    static String digest(byte[] x) { return b64(sha256(x)); }
    static String nonce() {
        byte[] b = new byte[24];
        RANDOM.nextBytes(b);
        return b64(b);
    }
    static SecureRandom random() { return RANDOM; }

    static byte[] ascii(String s) { return s.getBytes(StandardCharsets.US_ASCII); }

    /** String.prototype.split('.') without limit: keeps empty pieces. */
    static List<String> splitDots(String s) {
        List<String> out = new ArrayList<>();
        int start = 0;
        while (true) {
            int k = s.indexOf('.', start);
            if (k < 0) { out.add(s.substring(start)); return out; }
            out.add(s.substring(start, k));
            start = k + 1;
        }
    }

    static byte[] copy(byte[] b) { return b == null ? null : b.clone(); }

    /**
     * assertStrongEd25519 of the reference (ed25519-key.mjs): canonical encoding (y < p, no x = 0 with the sign
     * bit), point on the curve, prime order ([L]A = identity) and not the identity. A small-order key lets anyone
     * forge a signature without the private key, so such keys are never admitted.
     */
    static boolean isStrongEd25519(byte[] raw) {
        if (raw == null || raw.length != 32) return false;
        try { return org.bouncycastle.math.ec.rfc8032.Ed25519.validatePublicKeyFull(raw, 0); }
        catch (RuntimeException e) { return false; }
    }
    static byte[] strongEd25519(byte[] raw) {
        if (raw == null || raw.length != 32) throw new IllegalArgumentException("invalid Ed25519 key length");
        if (!isStrongEd25519(raw)) throw new IllegalArgumentException("weak Ed25519 public key (not a canonical prime-order point)");
        return raw;
    }
}
