package org.huaproof;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Verification of an exported traceability journal and of its signed checkpoint (reference: library/JOURNAL.md).
 * The port verifies a journal produced by the reference; it does not write one.
 */
public final class Journal {
    private static final String FORMAT = "hua-proof-journal-v1", CHECKPOINT = "hua-proof-checkpoint-v1";
    private static final int MAX_EXPORT = 1_000_000;
    private static final Set<String> KINDS = new HashSet<>(Arrays.asList("packet", "managed", "agile", "media", "artifact",
        "enrollment-endorsement", "enrollment-possession", "device-binding", "quorum-document", "proof"));
    private static final Set<String> STATUSES = new HashSet<>(Arrays.asList("accepted", "refused", "not_established", "issued"));
    private static final Pattern HASH = Pattern.compile("[A-Za-z0-9_-]{43}");
    private static final Pattern JOURNAL_ID = Pattern.compile("[A-Za-z0-9_-]{32}");
    private static final Pattern REASON = Pattern.compile("[a-z0-9_]{1,96}");

    private Journal() {}

    /**
     * One of three states: "intact" (matches the signed checkpoint), "broken" (alteration proven, {@code seq} gives
     * the line) or "not_evaluated" (nothing trustworthy to compare with). Fields that do not apply are null.
     */
    public static final class State {
        public final String status, reason, signer;
        public final Long seq, entries, head, sealedThrough;

        State(String status, String reason, Long seq, Long entries, Long head, Long sealedThrough, String signer) {
            this.status = status; this.reason = reason; this.seq = seq; this.entries = entries; this.head = head;
            this.sealedThrough = sealedThrough; this.signer = signer;
        }

        public boolean isIntact() { return "intact".equals(status); }

        @Override public boolean equals(Object o) {
            if (!(o instanceof State)) return false;
            State x = (State) o;
            return status.equals(x.status) && reason.equals(x.reason) && Objects.equals(seq, x.seq) && Objects.equals(entries, x.entries)
                && Objects.equals(head, x.head) && Objects.equals(sealedThrough, x.sealedThrough) && Objects.equals(signer, x.signer);
        }
        @Override public int hashCode() { return Objects.hash(status, reason, seq, entries, head, sealedThrough, signer); }
        @Override public String toString() {
            return status + "/" + reason + (seq == null ? "" : " seq=" + seq) + (entries == null ? "" : " entries=" + entries)
                + (head == null ? "" : " head=" + head) + (sealedThrough == null ? "" : " sealedThrough=" + sealedThrough)
                + (signer == null ? "" : " signer=" + signer);
        }
    }

    /** A signed statement of the journal holder about the end of the journal at one moment. */
    public static final class Checkpoint {
        public final String id, hash, signer, kid;
        public final long seq, at;
        final byte[] signed, signature;

        Checkpoint(String id, long seq, String hash, long at, String signer, String kid, byte[] signed, byte[] signature) {
            this.id = id; this.seq = seq; this.hash = hash; this.at = at; this.signer = signer; this.kid = kid;
            this.signed = signed; this.signature = signature;
        }

        @Override public String toString() {
            return "checkpoint id=" + id + " seq=" + seq + " hash=" + hash + " at=" + at + " signer=" + signer + " kid=" + kid;
        }
    }

    private static String sha(String text) { return Codec.digest(text.getBytes(StandardCharsets.UTF_8)); }
    private static String genesis(String id) { return sha("[\"" + FORMAT + "\",\"genesis\",\"" + id + "\"]"); }

    private static String text(Object v, Pattern p) { return v instanceof String && p.matcher((String) v).matches() ? (String) v : null; }
    private static String among(Object v, Set<String> allowed) { return v instanceof String && allowed.contains(v) ? (String) v : null; }
    private static String identifier(Object v) { return Codec.isIdentifier(v) ? (String) v : null; }

    /** A JSON number that is a non-negative safe integer, like Number.isSafeInteger(x) &amp;&amp; x &gt;= 0. */
    private static Long natural(Object v) {
        if (!(v instanceof Double)) return null;
        double d = (Double) v;
        return !Double.isNaN(d) && !Double.isInfinite(d) && Math.rint(d) == d && d >= 0 && d <= (double) Json.MAX_SAFE ? Long.valueOf((long) d) : null;
    }

    private static Object get(Object obj, String name) { return obj instanceof Map ? ((Map<?, ?>) obj).get(name) : null; }

    private static Object parse(String textValue) {
        try { return Json.parseLenient(textValue); } catch (IllegalArgumentException | StackOverflowError e) { return null; }
    }

    private static final class Line {
        long seq, at, profile;
        String direction, kind, subject, role, purpose, audience, kid, status, reason, proof, prev, hash;

        /**
         * The hash covers every field, the format label and the hash of the previous line. Every string has been
         * checked against a pattern made of characters that JSON never escapes.
         */
        String lineHash() {
            return sha("[" + String.join(",", q(FORMAT), Long.toString(seq), Long.toString(at), q(direction), q(kind), q(subject), q(role),
                q(purpose), q(audience), Long.toString(profile), q(kid), q(status), q(reason), q(proof), q(prev)) + "]");
        }
        private static String q(String s) { return "\"" + s + "\""; }
    }

    private static Line readLine(Object e) {
        if (!(e instanceof Map)) return null;
        Long seq = natural(get(e, "seq")), at = natural(get(e, "at")), profile = natural(get(e, "profile"));
        Line l = new Line();
        Object direction = get(e, "direction");
        l.direction = "received".equals(direction) || "issued".equals(direction) ? (String) direction : null;
        l.kind = among(get(e, "kind"), KINDS);
        l.subject = identifier(get(e, "subject"));
        l.role = Codec.isRole(get(e, "role")) ? (String) get(e, "role") : null;
        l.purpose = identifier(get(e, "purpose"));
        l.audience = identifier(get(e, "audience"));
        l.kid = text(get(e, "kid"), HASH);
        l.status = among(get(e, "status"), STATUSES);
        l.reason = text(get(e, "reason"), REASON);
        l.proof = text(get(e, "proof"), HASH);
        l.prev = text(get(e, "prev"), HASH);
        l.hash = text(get(e, "hash"), HASH);
        if (seq == null || at == null || profile == null || (profile < 1L || profile > 3L) || l.direction == null || l.kind == null
            || l.subject == null || l.role == null || l.purpose == null || l.audience == null || l.kid == null || l.status == null
            || l.reason == null || l.proof == null || l.prev == null || l.hash == null
            || "issued".equals(l.status) != "issued".equals(l.direction)) return null;
        l.seq = seq; l.at = at; l.profile = profile;
        return l;
    }

    /** Strict reading of a checkpoint; null for anything that is not exactly canonical. The signature is not verified. */
    public static Checkpoint readCheckpoint(String token) {
        if (token == null || token.length() > 2048) return null;
        String[] parts = token.split("\\.", -1);
        if (parts.length != 3) return null;
        byte[] headerBytes = Codec.canonical(parts[0], 1, 256);
        if (headerBytes == null) return null;
        String kid = text(get(parse(new String(headerBytes, StandardCharsets.UTF_8)), "kid"), HASH);
        if (kid == null || Codec.canonical(kid, 32, 32) == null) return null;
        String header = "{\"alg\":\"Ed25519\",\"typ\":\"" + CHECKPOINT + "\",\"kid\":\"" + kid + "\"}";
        if (!parts[0].equals(Codec.b64(header.getBytes(StandardCharsets.UTF_8)))) return null;
        byte[] payloadBytes = Codec.canonical(parts[1], 1, 1024);
        if (payloadBytes == null) return null;
        Object payload = parse(new String(payloadBytes, StandardCharsets.UTF_8));
        if (!(payload instanceof List) || ((List<?>) payload).size() != 6) return null;
        List<?> list = (List<?>) payload;
        Long version = natural(list.get(0)), seq = natural(list.get(2)), at = natural(list.get(4));
        String id = text(list.get(1), JOURNAL_ID), hash = text(list.get(3), HASH), signer = identifier(list.get(5));
        if (version == null || version != 1L || seq == null || at == null || id == null || hash == null || signer == null) return null;
        String canonical = "[1,\"" + id + "\"," + seq + ",\"" + hash + "\"," + at + ",\"" + signer + "\"]";
        if (!parts[1].equals(Codec.b64(canonical.getBytes(StandardCharsets.UTF_8)))) return null;
        byte[] signature = Codec.canonical(parts[2], 64, 64);
        if (signature == null) return null;
        return new Checkpoint(id, seq, hash, at, signer, kid, Codec.ascii(parts[0] + "." + parts[1]), signature);
    }

    private static Checkpoint trusted(String token, byte[] publicKey) {
        Checkpoint seal = readCheckpoint(token);
        if (seal == null || publicKey == null || publicKey.length != 32 || !Codec.isStrongEd25519(publicKey)) return null;
        return seal.kid.equals(Codec.digest(publicKey)) && ProofV1.verifySignature(publicKey, seal.signed, seal.signature) ? seal : null;
    }

    private static final class Broken extends RuntimeException {
        private static final long serialVersionUID = 1L;
        final String reason;
        final long seq;
        Broken(String reason, long seq) { super(reason, null, false, false); this.reason = reason; this.seq = seq; }
    }
    private static void check(boolean ok, String reason, long seq) { if (!ok) throw new Broken(reason, seq); }

    /** Verifies the JSON export of a journal without a checkpoint: the result is "broken" or "not_evaluated". */
    public static State verifyExport(String exportedJson) { return verifyExport(exportedJson, null, null); }

    /**
     * Verifies the JSON export of a journal. {@code checkpoint} may be null; {@code publicKey} is the raw 32-byte
     * Ed25519 key of the journal holder, obtained through an independent channel.
     *
     * @throws IllegalArgumentException when the input is not a journal export at all
     */
    public static State verifyExport(String exportedJson, String checkpoint, byte[] publicKey) {
        Object root = exportedJson == null ? null : parse(exportedJson);
        String id = text(get(root, "id"), JOURNAL_ID);
        Object base = get(root, "base"), top = get(root, "head"), entries = get(root, "entries");
        Long baseSeq = natural(get(base, "seq")), headSeq = natural(get(top, "seq"));
        String baseHash = text(get(base, "hash"), HASH), headHash = text(get(top, "hash"), HASH);
        if (!(root instanceof Map) || !FORMAT.equals(get(root, "format")) || id == null || baseSeq == null || baseHash == null
            || headSeq == null || headHash == null || !(entries instanceof List) || ((List<?>) entries).size() > MAX_EXPORT)
            throw new IllegalArgumentException("invalid journal export");
        Checkpoint seal = checkpoint == null ? null : trusted(checkpoint, publicKey);
        boolean untrusted = checkpoint != null && seal == null;
        long seq = baseSeq, at = 0, count = 0;
        String prev = baseHash;
        try {
            check(baseSeq > 0 || baseHash.equals(genesis(id)), "genesis_mismatch", 0);
            for (Object raw : (List<?>) entries) {
                Line line = readLine(raw);
                check(line != null, "line_malformed", seq + 1);
                check(line.seq == seq + 1, "sequence_gap", seq + 1);
                check(line.prev.equals(prev), "chain_link_mismatch", line.seq);
                check(line.at >= at, "time_reversed", line.seq);
                check(line.lineHash().equals(line.hash), "line_altered", line.seq);
                check(seal == null || !seal.id.equals(id) || line.seq != seal.seq || line.hash.equals(seal.hash), "checkpoint_mismatch", line.seq);
                seq = line.seq; prev = line.hash; at = line.at; count++;
            }
            check(headSeq == seq && headHash.equals(prev), "head_mismatch", seq);
            if (seal != null) {
                check(seal.id.equals(id), "checkpoint_for_another_journal", seal.seq);
                check(seal.seq <= seq, "truncated_after_checkpoint", seq);
                check(seal.seq != baseSeq || seal.hash.equals(baseHash), "checkpoint_mismatch", seal.seq);
            }
        } catch (Broken broken) {
            return new State("broken", broken.reason, broken.seq, null, null, null, null);
        }
        if (untrusted) return new State("not_evaluated", "checkpoint_signature_invalid", null, count, seq, null, null);
        if (seal == null) return new State("not_evaluated", "no_checkpoint", null, count, seq, null, null);
        if (seal.seq < baseSeq) return new State("not_evaluated", "checkpoint_before_retained_history", null, count, seq, null, null);
        return new State("intact", "matches_checkpoint", null, count, seq, seal.seq, seal.signer);
    }
}
