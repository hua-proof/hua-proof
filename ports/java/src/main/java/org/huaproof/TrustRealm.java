package org.huaproof;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * One managed trust realm (trust.mjs over an IdentityStore): quorum-signed snapshots applied with every history
 * rule of {@code commitSnapshot}, and managed packets verified against the current snapshot
 * ({@code verifyManagedPacket}). Receipts and the decision clock are shared between both operations, as in the
 * reference store. All public methods are synchronized.
 */
public final class TrustRealm {
    static final String PURPOSE = "distributed-trust-snapshot-v1";
    static final int MAX_ENTRIES = 256, MAX_KEYS = 7;
    public static final long DEFAULT_MAX_AGE_MS = 900_000L;

    /** An authority: identifier and raw 32-byte Ed25519 public key. */
    public static final class Authority {
        public final String id;
        final byte[] raw;
        public Authority(String id, byte[] rawPublicKey) {
            this.id = id;
            this.raw = rawPublicKey == null ? null : rawPublicKey.clone();
        }
    }

    /** One snapshot entry: [id, role, publicKey(base64url), issuer|null]. */
    static final class Row {
        final String id, role, key, issuer;
        Row(String id, String role, String key, String issuer) { this.id = id; this.role = role; this.key = key; this.issuer = issuer; }
        List<Object> wire() { return Json.list(id, role, key, issuer == null ? Json.NULL : issuer); }
    }

    static final class Snapshot {
        String realm, digest;
        long sequence, issuedAt, expiresAt;
        List<Row> entries;
        List<String> closed;
    }

    private static final class Actor {
        final String role, issuer;
        String lastKey;
        Actor(String role, String issuer, String lastKey) { this.role = role; this.issuer = issuer; this.lastKey = lastKey; }
    }

    private static final class KeyRecord {
        final String subject;
        boolean retired;
        KeyRecord(String subject, boolean retired) { this.subject = subject; this.retired = retired; }
    }

    // ---- policy (immutable)
    private final String realm;
    private final List<String[]> authorities; // sorted [id, raw b64]
    private final int threshold;
    private final long maxAgeMs, minSequence;

    // ---- history
    private Snapshot snapshot;
    private final Map<String, Actor> actors = new LinkedHashMap<>();
    private final Set<List<String>> authoritiesSeen = new LinkedHashSet<>();
    private final Set<String> seenAuthorityIds = new HashSet<>(), seenAuthorityKeys = new HashSet<>();
    private final Set<String> closedSubjects = new LinkedHashSet<>();
    private final Map<String, KeyRecord> keyHistory = new LinkedHashMap<>();
    private ReplayState state = new ReplayState();

    /** configureTrustRealm with the given policy (no recovery authorities). */
    public TrustRealm(String realm, List<Authority> authorities, int threshold, long maxAgeMs, long minSequence) {
        this.realm = Codec.identifier(realm, "realm");
        if (authorities == null || authorities.size() > MAX_KEYS) throw new IllegalArgumentException("invalid authority roster");
        List<String[]> a = new ArrayList<>();
        for (Authority x : authorities) {
            if (x == null) throw new IllegalArgumentException("invalid authority roster");
            Codec.identifier(x.id, "identifier");
            Codec.strongEd25519(x.raw);
            a.add(new String[] {x.id, Codec.b64(x.raw)});
        }
        a.sort((p, q) -> p[0].compareTo(q[0]));
        if (threshold < 1 || threshold > a.size()) throw new IllegalArgumentException("invalid threshold");
        Set<String> ids = new HashSet<>(), keys = new HashSet<>();
        for (String[] r : a) {
            if (!ids.add(r[0]) || !keys.add(r[1])) throw new IllegalArgumentException("authority roles must use distinct identities and keys");
        }
        if (minSequence < 1 || minSequence > Json.MAX_SAFE) throw new IllegalArgumentException("invalid sequence floor");
        if (maxAgeMs < 1000 || maxAgeMs > 1_800_000) throw new IllegalArgumentException("invalid maximum trust document age");
        this.authorities = Collections.unmodifiableList(a);
        this.threshold = threshold;
        this.maxAgeMs = maxAgeMs;
        this.minSequence = minSequence;
        for (String[] r : a) rememberAuthority(r[0], r[1]);
    }

    /** Policy defaults of the reference: threshold 2, maxAgeMs 900 000, minSequence 1. */
    public TrustRealm(String realm, List<Authority> authorities) {
        this(realm, authorities, 2, DEFAULT_MAX_AGE_MS, 1);
    }

    public String realm() { return realm; }

    private void rememberAuthority(String id, String key) {
        if (authoritiesSeen.add(Arrays.asList(id, key))) {
            seenAuthorityIds.add(id);
            seenAuthorityKeys.add(key);
        }
    }

    // ------------------------------------------------------------------ managed audience

    /** managedAudience(realm, audience) = "managed-v1:" + base64url(SHA-256(JSON.stringify([realm, audience]))). */
    public static String managedAudience(String realm, String audience) {
        Codec.identifier(realm, "identifier");
        Codec.identifier(audience, "identifier");
        return "managed-v1:" + Codec.digest(Json.stringifyUtf8(Json.list(realm, audience)));
    }

    // ------------------------------------------------------------------ snapshot body (bodySnapshot)

    static Snapshot bodySnapshot(byte[] body) throws Codec.Bad {
        Object parsed = ProofV1.parse(body);
        if (!Arrays.equals(Json.stringifyUtf8(parsed), body)) throw new Codec.Bad("noncanonical management body");
        if (!(parsed instanceof List)) throw new Codec.Bad("invalid trust metadata");
        List<?> p = (List<?>) parsed;
        if (p.size() != 7 || !Long.valueOf(1).equals(p.get(0))) throw new Codec.Bad("invalid trust metadata");
        if (!Codec.isIdentifier(p.get(1))) throw new Codec.Bad("invalid identifier");
        if (!(p.get(2) instanceof Long) || (Long) p.get(2) < 1) throw new Codec.Bad("invalid sequence");
        if (!Codec.isMillis(p.get(3)) || !Codec.isMillis(p.get(4))) throw new Codec.Bad("invalid time");
        long issuedAt = (Long) p.get(3), expiresAt = (Long) p.get(4);
        long life = expiresAt - issuedAt;
        if (life < 1000 || life > 1_800_000) throw new Codec.Bad("invalid trust lifetime");
        Snapshot s = new Snapshot();
        s.realm = (String) p.get(1);
        s.sequence = (Long) p.get(2);
        s.issuedAt = issuedAt;
        s.expiresAt = expiresAt;
        s.entries = rowsFromWire(p.get(5));
        s.closed = closedSubjects(p.get(6));
        s.digest = Codec.digest(body);
        return s;
    }

    static List<Row> rowsFromWire(Object values) throws Codec.Bad {
        if (!(values instanceof List) || ((List<?>) values).size() > MAX_ENTRIES) throw new Codec.Bad("invalid entries");
        String prev = null;
        Set<String> publicKeys = new HashSet<>();
        Map<String, String> known = new HashMap<>();
        List<Row> out = new ArrayList<>();
        for (Object row : (List<?>) values) {
            if (!(row instanceof List) || ((List<?>) row).size() != 4) throw new Codec.Bad("invalid trust entry");
            List<?> r = (List<?>) row;
            Object id = r.get(0), role = r.get(1), key = r.get(2), issuer = r.get(3);
            if (!Codec.isIdentifier(id) || !Codec.isRole(role)) throw new Codec.Bad("invalid trust entry");
            if (!Codec.isStrongEd25519(Codec.canonicalOrBad(key, 32, 32))) throw new Codec.Bad("weak Ed25519 public key");
            if (issuer != Json.NULL && !Codec.isIdentifier(issuer)) throw new Codec.Bad("invalid issuer");
            if ((prev != null && prev.compareTo((String) id) >= 0) || publicKeys.contains(key))
                throw new Codec.Bad("duplicate or unordered entry");
            if (id.equals(issuer) || ("service".equals(role) && issuer != Json.NULL)) throw new Codec.Bad("invalid issuer");
            prev = (String) id;
            publicKeys.add((String) key);
            known.put((String) id, (String) role);
            out.add(new Row((String) id, (String) role, (String) key, issuer == Json.NULL ? null : (String) issuer));
        }
        for (Row r : out) if (r.issuer != null && !"service".equals(known.get(r.issuer))) throw new Codec.Bad("issuer not active in snapshot");
        return out;
    }

    static List<String> closedSubjects(Object values) throws Codec.Bad {
        if (!(values instanceof List) || ((List<?>) values).size() > 256) throw new Codec.Bad("invalid closed subjects");
        String prev = null;
        List<String> out = new ArrayList<>();
        for (Object subject : (List<?>) values) {
            if (!Codec.isIdentifier(subject)) throw new Codec.Bad("invalid closed subject");
            if (prev != null && prev.compareTo((String) subject) >= 0) throw new Codec.Bad("duplicate or unordered closed subject");
            prev = (String) subject;
            out.add(prev);
        }
        return out;
    }

    // ------------------------------------------------------------------ quorum (signedByRoster)

    static Verdict signedByRoster(List<?> tokens, List<String[]> configRows, int threshold, String purpose, String realm, long now) {
        if (tokens == null || tokens.size() < threshold || tokens.size() > MAX_KEYS || threshold < 1)
            return Verdict.notEstablished("insufficient_authority_signatures");
        Map<String, ProofV1.Pin> p = new HashMap<>();
        for (String[] r : configRows) {
            byte[] raw = Codec.canonical(r[1], 32, 32);
            p.put(Codec.digest(raw), new ProofV1.Pin(r[0], "service", raw, true));
        }
        Set<String> subjects = new HashSet<>();
        byte[] body = null;
        Proof first = null;
        for (Object item : tokens) { // iterate as Object: a raw-typed list may hold anything
            Object kid;
            String token;
            try {
                if (!(item instanceof String) || ((String) item).length() > 120_000) throw new Codec.Bad("invalid token");
                token = (String) item;
                int dot = token.indexOf('.');
                String h = dot < 0 ? token : token.substring(0, dot);
                byte[] hb = Codec.canonicalOrBad(h, 1, 256);
                kid = Json.headerKid(new String(hb, StandardCharsets.UTF_8));
            } catch (Codec.Bad | RuntimeException e) {
                return Verdict.refused("malformed_authority_proof");
            }
            ProofV1.Pin actor = kid instanceof String ? p.get(kid) : null;
            if (actor == null) return Verdict.refused("unapproved_authority");
            Verdict v = ProofV1.inspect(p::get, token, new Expected(actor.id, "service", purpose, realm), now);
            if (!v.isAccepted()) return v;
            if (subjects.contains(actor.id)) return Verdict.refused("duplicate_authority");
            if (body != null && (!Arrays.equals(body, v.proof.body()) || first.issuedAt != v.proof.issuedAt || first.expiresAt != v.proof.expiresAt))
                return Verdict.refused("authority_payloads_disagree");
            body = v.proof.body();
            if (first == null) first = v.proof;
            subjects.add(actor.id);
        }
        if (subjects.size() < threshold) return Verdict.notEstablished("insufficient_authority_signatures");
        return new Verdict(Verdict.ACCEPTED, "authority_quorum", first, null, null, body);
    }

    // ------------------------------------------------------------------ commitSnapshot

    private Verdict commitSnapshot(List<?> tokens, long now) {
        Verdict v = signedByRoster(tokens, authorities, threshold, PURPOSE, realm, now);
        if (!v.isAccepted()) return v;
        Snapshot s;
        try { s = bodySnapshot(v.quorumBody); } catch (Codec.Bad | RuntimeException e) { return Verdict.refused("invalid_trust_metadata"); }
        if (!s.realm.equals(realm) || s.issuedAt > now || s.expiresAt <= now || s.expiresAt - s.issuedAt > maxAgeMs
            || s.issuedAt != v.proof.issuedAt || s.expiresAt != v.proof.expiresAt)
            return Verdict.refused("unacceptable_trust_validity");
        Snapshot old = snapshot;
        if (s.sequence < minSequence || (old != null && s.sequence < old.sequence)) return Verdict.refused("trust_rollback");
        if (old != null && s.sequence == old.sequence)
            return s.digest.equals(old.digest)
                ? new Verdict(Verdict.ACCEPTED, "trust_already_current", null, s.sequence, null, null)
                : Verdict.refused("conflicting_trust_sequence");
        if (old != null && s.issuedAt < old.issuedAt) return Verdict.refused("trust_issued_before_previous");
        Set<String> actorIds = new HashSet<>(), privilegedKeys = new HashSet<>();
        for (String[] r : authorities) { actorIds.add(r[0]); privilegedKeys.add(r[1]); }
        Set<String> latest = new HashSet<>();
        for (Row r : s.entries) latest.add(r.key);
        Set<String> closed = new HashSet<>(s.closed);
        if (old != null) for (String id : old.closed) if (!closed.contains(id)) return Verdict.refused("closed_history_rollback");
        for (Row r : s.entries) {
            if (closed.contains(r.id) || closedSubjects.contains(r.id)) return Verdict.refused("trust_subject_permanently_closed");
            if (actorIds.contains(r.id) || privilegedKeys.contains(r.key) || seenAuthorityIds.contains(r.id) || seenAuthorityKeys.contains(r.key))
                return Verdict.refused("authority_key_used_as_workload");
            KeyRecord retired = keyHistory.get(r.key);
            if (retired != null && (retired.retired || !retired.subject.equals(r.id))) return Verdict.refused("retired_or_reassigned_trust_key");
            Actor known = actors.get(r.id);
            if (known != null && (!known.role.equals(r.role) || !eq(known.issuer, r.issuer)))
                return Verdict.refused("trust_subject_changed_role_or_issuer");
        }
        // All checks passed: record history (cannot fail from here on).
        if (old != null) for (Row r : old.entries) if (!latest.contains(r.key)) {
            KeyRecord k = keyHistory.get(r.key);
            if (k != null) k.retired = true;
        }
        closedSubjects.addAll(s.closed);
        for (Row r : s.entries) {
            Actor a = actors.get(r.id);
            if (a == null) actors.put(r.id, new Actor(r.role, r.issuer, r.key)); else a.lastKey = r.key;
            if (!keyHistory.containsKey(r.key)) keyHistory.put(r.key, new KeyRecord(r.id, false));
        }
        snapshot = s;
        return new Verdict(Verdict.ACCEPTED, "trust_updated", null, s.sequence, s.expiresAt, null);
    }

    private static boolean eq(String a, String b) { return a == null ? b == null : a.equals(b); }

    /** applyTrustSnapshot: the decision clock is advanced, then the snapshot is committed or refused. */
    public synchronized Verdict applySnapshot(List<String> tokens, long now) {
        Codec.millis(now, "time");
        long t = state.clock(now);
        return commitSnapshot(tokens == null ? null : new ArrayList<Object>(tokens), t);
    }

    // ------------------------------------------------------------------ managed packets

    private Verdict trustState(long now, long floor) {
        Snapshot s = snapshot;
        if (s == null || s.sequence < Math.max(minSequence, floor) || s.issuedAt > now || s.expiresAt <= now)
            return Verdict.notEstablished("trust_state_missing_or_stale");
        return Verdict.of(Verdict.ACCEPTED, "trust_fresh");
    }

    private Verdict assessManaged(String token, Expected expected, long now, long floor) {
        Verdict trust = trustState(now, floor);
        if (!trust.isAccepted()) return trust;
        Map<String, ProofV1.Pin> map = new HashMap<>();
        for (Row r : snapshot.entries) {
            byte[] raw = Codec.canonical(r.key, 32, 32);
            map.put(Codec.digest(raw), new ProofV1.Pin(r.id, r.role, raw, true));
        }
        return ProofV1.inspect(map::get, token, expected.withAudience(managedAudience(realm, expected.audience)), now);
    }

    /** verifyManagedPacket with the default sequence floor. {@code expected.audience} is the plain audience. */
    public synchronized Verdict verifyManaged(String token, Expected expected, long now) {
        return verifyManagedInternal(token, expected, now, 1);
    }

    /** verifyManagedPacket with an explicit minimum snapshot sequence. */
    public synchronized Verdict verifyManaged(String token, Expected expected, long now, long minSequenceFloor) {
        if (minSequenceFloor < 1 || minSequenceFloor > Json.MAX_SAFE) throw new IllegalArgumentException("invalid sequence floor");
        return verifyManagedInternal(token, expected, now, minSequenceFloor);
    }

    private Verdict verifyManagedInternal(String token, Expected expected, long now, long floor) {
        Expected.require(expected);
        Codec.millis(now, "time");
        long t = state.clock(now);
        Verdict v = assessManaged(token, expected, t, floor);
        if (!v.isAccepted()) return v;
        if (!state.consume(v.proof, t)) return Verdict.refused("already_received");
        return Verdict.accepted("verified_with_fresh_trust", v.proof.reportedAs(expected.audience));
    }

    /** Current snapshot sequence, or null. */
    public synchronized Long currentSequence() { return snapshot == null ? null : snapshot.sequence; }
    public synchronized Long lastSeen() { return state.seen(); }

    // ------------------------------------------------------------------ persistence

    /** Exports policy, history, snapshot, receipts and clock as JSON (no secret). Store it privately and atomically. */
    public synchronized String exportState() {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("format", "hua-proof-java-trust-realm-v1");
        m.put("realm", realm);
        Map<String, Object> pol = new LinkedHashMap<>();
        List<Object> a = new ArrayList<>();
        for (String[] r : authorities) a.add(Json.list(r[0], r[1]));
        pol.put("authorities", a);
        pol.put("threshold", (long) threshold);
        pol.put("maxAgeMs", maxAgeMs);
        pol.put("minSequence", minSequence);
        m.put("policy", pol);
        if (snapshot == null) m.put("snapshot", Json.NULL);
        else {
            Map<String, Object> s = new LinkedHashMap<>();
            s.put("realm", snapshot.realm);
            s.put("sequence", snapshot.sequence);
            s.put("issuedAt", snapshot.issuedAt);
            s.put("expiresAt", snapshot.expiresAt);
            List<Object> e = new ArrayList<>();
            for (Row r : snapshot.entries) e.add(r.wire());
            s.put("entries", e);
            s.put("closed", new ArrayList<Object>(snapshot.closed));
            s.put("digest", snapshot.digest);
            m.put("snapshot", s);
        }
        List<Object> act = new ArrayList<>();
        for (Map.Entry<String, Actor> e : actors.entrySet())
            act.add(Json.list(e.getKey(), e.getValue().role, e.getValue().issuer == null ? Json.NULL : e.getValue().issuer, e.getValue().lastKey));
        m.put("actors", act);
        List<Object> seen = new ArrayList<>();
        for (List<String> p : authoritiesSeen) seen.add(Json.list(p.get(0), p.get(1)));
        m.put("authoritiesSeen", seen);
        m.put("closedSubjects", new ArrayList<Object>(closedSubjects));
        List<Object> kh = new ArrayList<>();
        for (Map.Entry<String, KeyRecord> e : keyHistory.entrySet()) kh.add(Json.list(e.getKey(), e.getValue().subject, e.getValue().retired));
        m.put("keyHistory", kh);
        m.put("clock", state.exportClock());
        m.put("receipts", state.exportReceipts());
        return Json.stringify(m);
    }

    /** Rebuilds a realm from {@link #exportState()}; any inconsistency throws IllegalArgumentException. */
    public static TrustRealm importState(String json) {
        Object root = Json.parse(json);
        if (!(root instanceof Map)) throw new IllegalArgumentException("invalid trust realm state");
        Map<?, ?> m = (Map<?, ?>) root;
        if (!"hua-proof-java-trust-realm-v1".equals(m.get("format")) || m.size() != 10) throw new IllegalArgumentException("invalid trust realm state");
        if (!(m.get("policy") instanceof Map)) throw new IllegalArgumentException("invalid policy");
        Map<?, ?> pol = (Map<?, ?>) m.get("policy");
        List<Authority> auth = new ArrayList<>();
        for (Object row : Verifier.listOf(pol.get("authorities"))) {
            if (!(row instanceof List) || ((List<?>) row).size() != 2) throw new IllegalArgumentException("invalid authority");
            List<?> r = (List<?>) row;
            auth.add(new Authority(Verifier.str(r.get(0)), Codec.canonicalOrThrow(r.get(1), 32, 32, "authority key")));
        }
        TrustRealm t = new TrustRealm(Verifier.str(m.get("realm")), auth, (int) safe(pol.get("threshold"), 1, MAX_KEYS),
            safe(pol.get("maxAgeMs"), 1000, 1_800_000), safe(pol.get("minSequence"), 1, Json.MAX_SAFE));
        try {
            Object snap = m.get("snapshot");
            if (snap != Json.NULL) {
                if (!(snap instanceof Map) || ((Map<?, ?>) snap).size() != 7) throw new IllegalArgumentException("invalid snapshot");
                Map<?, ?> s = (Map<?, ?>) snap;
                Snapshot x = new Snapshot();
                x.realm = Codec.identifier(Verifier.str(s.get("realm")), "realm");
                if (!x.realm.equals(t.realm)) throw new IllegalArgumentException("snapshot of another realm");
                x.sequence = safe(s.get("sequence"), 1, Json.MAX_SAFE);
                x.issuedAt = safe(s.get("issuedAt"), 0, Json.MAX_SAFE);
                x.expiresAt = safe(s.get("expiresAt"), 0, Json.MAX_SAFE);
                if (x.expiresAt - x.issuedAt < 1000 || x.expiresAt - x.issuedAt > 1_800_000) throw new IllegalArgumentException("invalid snapshot lifetime");
                x.entries = rowsFromWire(s.get("entries"));
                x.closed = closedSubjects(s.get("closed"));
                Codec.canonicalOrThrow(s.get("digest"), 32, 32, "snapshot digest");
                x.digest = (String) s.get("digest");
                t.snapshot = x;
            }
        } catch (Codec.Bad e) {
            throw new IllegalArgumentException("invalid snapshot: " + e.getMessage());
        }
        for (Object row : Verifier.listOf(m.get("actors"))) {
            List<?> r = Verifier.row4(row);
            if (!Codec.isIdentifier(r.get(0)) || !Codec.isRole(r.get(1)) || (r.get(2) != Json.NULL && !Codec.isIdentifier(r.get(2)))
                || Codec.canonical(r.get(3), 32, 32) == null || t.actors.containsKey(r.get(0))) throw new IllegalArgumentException("invalid actor");
            t.actors.put((String) r.get(0), new Actor((String) r.get(1), r.get(2) == Json.NULL ? null : (String) r.get(2), (String) r.get(3)));
        }
        for (Object row : Verifier.listOf(m.get("authoritiesSeen"))) {
            if (!(row instanceof List) || ((List<?>) row).size() != 2) throw new IllegalArgumentException("invalid authority history");
            List<?> r = (List<?>) row;
            if (!Codec.isIdentifier(r.get(0)) || Codec.canonical(r.get(1), 32, 32) == null) throw new IllegalArgumentException("invalid authority history");
            t.rememberAuthority((String) r.get(0), (String) r.get(1));
        }
        for (Object id : Verifier.listOf(m.get("closedSubjects"))) {
            if (!Codec.isIdentifier(id)) throw new IllegalArgumentException("invalid closed subject");
            t.closedSubjects.add((String) id);
        }
        for (Object row : Verifier.listOf(m.get("keyHistory"))) {
            if (!(row instanceof List) || ((List<?>) row).size() != 3) throw new IllegalArgumentException("invalid key history");
            List<?> r = (List<?>) row;
            if (Codec.canonical(r.get(0), 32, 32) == null || !Codec.isIdentifier(r.get(1)) || t.keyHistory.containsKey(r.get(0)))
                throw new IllegalArgumentException("invalid key history");
            t.keyHistory.put((String) r.get(0), new KeyRecord((String) r.get(1), Verifier.bool(r.get(2))));
        }
        t.state = ReplayState.restore(m.get("clock"), m.get("receipts"));
        return t;
    }

    private static long safe(Object x, long lo, long hi) {
        if (!(x instanceof Long) || (Long) x < lo || (Long) x > hi) throw new IllegalArgumentException("invalid exported number");
        return (Long) x;
    }
}
