package org.huaproof;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import org.bouncycastle.crypto.params.Ed25519PublicKeyParameters;
import org.bouncycastle.crypto.signers.Ed25519Signer;

/** hua-proof-v1 (Ed25519): strict reading and the ordered checks of proof.mjs. */
final class ProofV1 {
    private ProofV1() {}

    static final String TYPE = "hua-proof-v1", ALG = "Ed25519";

    /** A pinned Ed25519 key as seen by inspect(). */
    static final class Pin {
        final String id, role;
        final byte[] raw;
        final boolean active;
        Pin(String id, String role, byte[] raw, boolean active) { this.id = id; this.role = role; this.raw = raw; this.active = active; }
    }

    interface Lookup { Pin find(String kid); }

    static String header(String kid) {
        Map<String, Object> h = new LinkedHashMap<>();
        h.put("alg", ALG);
        h.put("typ", TYPE);
        h.put("kid", kid);
        return Codec.b64(Json.stringifyUtf8(h));
    }

    static Proof read(String token) throws Codec.Bad {
        if (token == null || token.length() > Codec.MAX_PACKET) throw new Codec.Bad("invalid packet");
        List<String> chunks = Codec.splitDots(token);
        if (chunks.size() != 3) throw new Codec.Bad("not a compact packet");
        String h = chunks.get(0), p = chunks.get(1), s = chunks.get(2);
        Object meta = parse(Codec.canonicalOrBad(h, 1, 256));
        if (!(meta instanceof Map)) throw new Codec.Bad("invalid header");
        Object kid = ((Map<?, ?>) meta).get("kid");
        Codec.canonicalOrBad(kid, 32, 32);
        if (!h.equals(header((String) kid))) throw new Codec.Bad("unsupported profile or noncanonical header");
        Object payload = parse(Codec.canonicalOrBad(p, 1, 88_500));
        if (!p.equals(Codec.b64(Json.stringifyUtf8(payload)))) throw new Codec.Bad("noncanonical payload");
        Fields f = Fields.of(payload, 1);
        byte[] sig = Codec.canonicalOrBad(s, 64, 64);
        return new Proof(1, f.subject, f.role, f.purpose, f.audience, f.id, f.issuedAt, f.expiresAt, f.body,
            (String) kid, sig, Codec.ascii(h + "." + p));
    }

    static Object parse(byte[] utf8) throws Codec.Bad {
        try { return Json.parseUtf8(utf8); } catch (IllegalArgumentException e) { throw new Codec.Bad("invalid JSON"); }
    }

    static boolean verifySignature(byte[] raw, byte[] signed, byte[] signature) {
        if (!Codec.isStrongEd25519(raw)) return false; // never reached through admission; kept as a last guard
        try {
            Ed25519Signer v = new Ed25519Signer();
            v.init(false, new Ed25519PublicKeyParameters(raw, 0));
            v.update(signed, 0, signed.length);
            return v.verifySignature(signature);
        } catch (RuntimeException e) {
            return false; // an unusable public key never verifies anything
        }
    }

    /** inspect() of proof.mjs: same checks, same order, same reasons. Never throws for hostile tokens. */
    static Verdict inspect(Lookup lookup, String token, Expected expected, long now) {
        Proof p;
        try { p = read(token); } catch (Codec.Bad | RuntimeException e) { return Verdict.refused("malformed"); }
        Pin pin = lookup.find(p.kid);
        if (pin == null) return Verdict.notEstablished("unknown_signer");
        if (!pin.active) return Verdict.refused("inactive_signer");
        if (!verifySignature(pin.raw, p.signed, p.signature)) return Verdict.refused("invalid_signature");
        if (!pin.id.equals(p.subject) || !pin.role.equals(p.role) || !p.subject.equals(expected.subject) || !p.role.equals(expected.role))
            return Verdict.refused("unexpected_identity");
        if (!p.purpose.equals(expected.purpose) || !p.audience.equals(expected.audience)) return Verdict.refused("wrong_context");
        if (now >= p.expiresAt || p.issuedAt > now + Codec.SKEW_MS) return Verdict.refused("outside_validity_window");
        return Verdict.accepted("verified", p);
    }

    /** The nine payload fields shared by profiles 1 and 2. */
    static final class Fields {
        String subject, role, purpose, audience, id;
        long issuedAt, expiresAt;
        byte[] body;

        static Fields of(Object payload, long version) throws Codec.Bad {
            if (!(payload instanceof List)) throw new Codec.Bad("invalid proof fields");
            List<?> a = (List<?>) payload;
            if (a.size() != 9 || !Long.valueOf(version).equals(a.get(0))) throw new Codec.Bad("invalid proof fields");
            Fields f = new Fields();
            if (!Codec.isIdentifier(a.get(1)) || !Codec.isRole(a.get(2)) || !Codec.isIdentifier(a.get(3)) || !Codec.isIdentifier(a.get(4)))
                throw new Codec.Bad("invalid identifiers");
            Codec.canonicalOrBad(a.get(5), 24, 24);
            if (!Codec.isMillis(a.get(6)) || !Codec.isMillis(a.get(7))) throw new Codec.Bad("invalid time");
            f.subject = (String) a.get(1);
            f.role = (String) a.get(2);
            f.purpose = (String) a.get(3);
            f.audience = (String) a.get(4);
            f.id = (String) a.get(5);
            f.issuedAt = (Long) a.get(6);
            f.expiresAt = (Long) a.get(7);
            if (f.expiresAt <= f.issuedAt || f.expiresAt - f.issuedAt > Codec.MAX_TTL) throw new Codec.Bad("invalid validity interval");
            f.body = Codec.canonicalOrBad(a.get(8), 1, Codec.MAX_PAYLOAD);
            return f;
        }
    }

    /** Builds and checks the signing input exactly like signInputs(); throws IllegalArgumentException on misuse. */
    static String[] signingInput(int version, String subject, String role, String purpose, String audience,
                                 byte[] body, long now, long ttlMs, String id, String headerB64) {
        if (body == null || body.length < 1 || body.length > Codec.MAX_PAYLOAD) throw new IllegalArgumentException("invalid body size");
        long expiresAt;
        try { expiresAt = Math.addExact(now, ttlMs); } catch (ArithmeticException e) { throw new IllegalArgumentException("invalid validity interval"); }
        List<Object> payload = Json.list((long) version, subject, role, purpose, audience, id, now, expiresAt, Codec.b64(body));
        try { Fields.of(payload, version); } catch (Codec.Bad e) { throw new IllegalArgumentException(e.getMessage()); }
        return new String[] {headerB64, Codec.b64(Json.stringifyUtf8(payload))};
    }
}
