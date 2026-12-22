package org.huaproof;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Stateful verifier with pinned keys, replay receipts and a monotonic clock (verifyPacket of proof.mjs over an
 * IdentityStore). An accepted proof is consumed: the same proof a second time gives refused/already_received.
 * All public methods are synchronized; one instance can be shared between threads.
 */
public final class Verifier {
    private static final class Entry {
        final String id, role;
        final byte[] raw;
        boolean active;
        Entry(String id, String role, byte[] raw, boolean active) { this.id = id; this.role = role; this.raw = raw; this.active = active; }
    }
    private static final class PqEntry {
        final MlDsa65.Pin pin;
        boolean active;
        PqEntry(MlDsa65.Pin pin, boolean active) { this.pin = pin; this.active = active; }
    }

    private final Map<String, Entry> pins = new LinkedHashMap<>();      // kid -> Ed25519 pin
    private final Map<String, PqEntry> pqPins = new LinkedHashMap<>();  // kid -> ML-DSA-65 pin
    private ReplayState state = new ReplayState();

    public Verifier() {}

    // ------------------------------------------------------------------ pins

    /** Pins an Ed25519 key (raw 32 bytes) for an identity. One identity keeps one role and at most one active key. */
    public synchronized void pin(String id, String role, byte[] rawPublicKey, boolean active) {
        Codec.identifier(id, "identifier");
        Codec.role(role);
        Codec.strongEd25519(rawPublicKey);
        String kid = Codec.digest(rawPublicKey);
        if (pins.containsKey(kid)) throw new IllegalArgumentException("key already pinned");
        checkIdentity(id, role, active);
        pins.put(kid, new Entry(id, role, rawPublicKey.clone(), active));
    }

    /** Pins an ML-DSA-65 key (SPKI DER 1974 bytes). Same identity rules as {@link #pin}. */
    public synchronized void pinMlDsa65(String id, String role, byte[] spki, boolean active) {
        MlDsa65.Pin p = new MlDsa65.Pin(id, role, spki);
        if (pqPins.containsKey(p.kid)) throw new IllegalArgumentException("key already pinned");
        checkIdentity(id, role, active);
        pqPins.put(p.kid, new PqEntry(p, active));
    }

    private void checkIdentity(String id, String role, boolean active) {
        for (Entry e : pins.values()) {
            if (!e.id.equals(id)) continue;
            if (!e.role.equals(role)) throw new IllegalArgumentException("identity already pinned with another role");
            if (active && e.active) throw new IllegalArgumentException("identity already has an active key; use rotate");
        }
        for (PqEntry e : pqPins.values()) {
            if (!e.pin.id.equals(id)) continue;
            if (!e.pin.role.equals(role)) throw new IllegalArgumentException("identity already pinned with another role");
            if (active && e.active) throw new IllegalArgumentException("identity already has an active key; use rotate");
        }
    }

    /** Replaces the active Ed25519 key of an identity; the previous key becomes inactive. */
    public synchronized void rotate(String id, byte[] newRawPublicKey) {
        Codec.identifier(id, "identifier");
        Entry current = null;
        for (Entry e : pins.values()) if (e.id.equals(id) && e.active) current = e;
        if (current == null) throw new IllegalStateException("identity is not active");
        Codec.strongEd25519(newRawPublicKey);
        String kid = Codec.digest(newRawPublicKey);
        if (pins.containsKey(kid)) throw new IllegalArgumentException("rotation requires a different key");
        current.active = false;
        pins.put(kid, new Entry(id, current.role, newRawPublicKey.clone(), true));
    }

    /** Revokes an identity: every key it holds becomes inactive. Returns true if something changed. */
    public synchronized boolean revoke(String id) {
        Codec.identifier(id, "identifier");
        boolean changed = false;
        for (Entry e : pins.values()) if (e.id.equals(id) && e.active) { e.active = false; changed = true; }
        for (PqEntry e : pqPins.values()) if (e.pin.id.equals(id) && e.active) { e.active = false; changed = true; }
        return changed;
    }

    // ------------------------------------------------------------------ verification

    /** verifyPacket (profile 1, Ed25519). Reasons: those of inspect(), then already_received. */
    public synchronized Verdict verify(String token, Expected expected, long now) {
        Expected.require(expected);
        Codec.millis(now, "time");
        long t = state.clock(now);
        Verdict v = ProofV1.inspect(kid -> {
            Entry e = pins.get(kid);
            return e == null ? null : new ProofV1.Pin(e.id, e.role, e.raw, e.active);
        }, token, expected, t);
        return consume(v, t);
    }

    /**
     * Profile 2 (ML-DSA-65) with the same receipts and clock. The checks are verifyPQ's; an inactive (revoked)
     * key is treated as absent, as the reference does when a key leaves its directory (not_established/unknown_signer).
     */
    public synchronized Verdict verifyMlDsa65(String token, Expected expected, long now) {
        Expected.require(expected);
        Codec.millis(now, "time");
        long t = state.clock(now);
        Verdict v = MlDsa65.inspect(kid -> {
            PqEntry e = pqPins.get(kid);
            return e == null || !e.active ? null : e.pin;
        }, token, expected, t);
        return consume(v, t);
    }

    private Verdict consume(Verdict v, long t) {
        if (!v.isAccepted()) return v;
        if (!state.consume(v.proof, t)) return Verdict.refused("already_received");
        return Verdict.accepted("verified", v.proof);
    }

    /** Latest decision time observed, or null. */
    public synchronized Long lastSeen() { return state.seen(); }

    // ------------------------------------------------------------------ persistence

    /** Exports pins, receipts and clock as JSON. Contains no secret, but restoring an old export reopens replay. */
    public synchronized String exportState() {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("format", "hua-proof-java-verifier-v1");
        List<Object> p = new ArrayList<>();
        for (Entry e : pins.values()) p.add(Json.list(e.id, e.role, Codec.b64(e.raw), e.active));
        m.put("pins", p);
        List<Object> q = new ArrayList<>();
        for (PqEntry e : pqPins.values()) q.add(Json.list(e.pin.id, e.pin.role, Codec.b64(e.pin.spki), e.active));
        m.put("mldsa65Pins", q);
        m.put("clock", state.exportClock());
        m.put("receipts", state.exportReceipts());
        return Json.stringify(m);
    }

    /** Rebuilds a verifier from {@link #exportState()}; any inconsistency throws IllegalArgumentException. */
    public static Verifier importState(String json) {
        Object root = Json.parse(json);
        if (!(root instanceof Map)) throw new IllegalArgumentException("invalid verifier state");
        Map<?, ?> m = (Map<?, ?>) root;
        if (!"hua-proof-java-verifier-v1".equals(m.get("format")) || m.size() != 5) throw new IllegalArgumentException("invalid verifier state");
        Verifier v = new Verifier();
        for (Object row : listOf(m.get("pins"))) {
            List<?> a = row4(row);
            v.pin(str(a.get(0)), str(a.get(1)), Codec.canonicalOrThrow(a.get(2), 32, 32, "pinned key"), bool(a.get(3)));
        }
        for (Object row : listOf(m.get("mldsa65Pins"))) {
            List<?> a = row4(row);
            v.pinMlDsa65(str(a.get(0)), str(a.get(1)), MlDsa65.importPublicKey(str(a.get(2))), bool(a.get(3)));
        }
        v.state = ReplayState.restore(m.get("clock"), m.get("receipts"));
        return v;
    }

    static List<?> listOf(Object x) {
        if (!(x instanceof List)) throw new IllegalArgumentException("invalid exported list");
        return (List<?>) x;
    }
    static List<?> row4(Object x) {
        if (!(x instanceof List) || ((List<?>) x).size() != 4) throw new IllegalArgumentException("invalid exported row");
        return (List<?>) x;
    }
    static String str(Object x) {
        if (!(x instanceof String)) throw new IllegalArgumentException("invalid exported string");
        return (String) x;
    }
    static boolean bool(Object x) {
        if (!(x instanceof Boolean)) throw new IllegalArgumentException("invalid exported flag");
        return (Boolean) x;
    }
}
