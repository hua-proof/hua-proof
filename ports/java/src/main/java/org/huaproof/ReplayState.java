package org.huaproof;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.Iterator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;

/**
 * Monotonic decision clock and replay receipts, as in store.mjs ({@code clock} and {@code consume}).
 * Not thread-safe by itself: owners call it under their own lock.
 */
final class ReplayState {
    static final long CLOCK_SLACK_MS = 30_000L;

    private Long seen; // null until the first decision
    private final Map<String, Long> receipts = new HashMap<>();
    private final TreeMap<Long, Set<String>> byExpiry = new TreeMap<>();

    /** Thrown when the decision clock is rewound by more than the slack: a misuse or tampering, never a verdict. */
    static IllegalStateException rewind() { return new IllegalStateException("verification clock moved backwards"); }

    Long seen() { return seen; }

    /** Returns the decision time; never moves back. Throws (without changing anything) on a larger rewind. */
    long clock(long now) {
        Codec.millis(now, "time");
        if (seen != null && now < seen) {
            if (seen - now > CLOCK_SLACK_MS) throw rewind();
            return seen;
        }
        seen = now;
        return now;
    }

    private static String key(String subject, String audience, String id) {
        return subject + '\n' + audience + '\n' + id; // identifiers never contain a line feed
    }

    /** consume(p, now): purges receipts whose expiry <= now, then records (subject, audience, id). */
    boolean consume(Proof p, long now) {
        purge(now);
        String k = key(p.subject, p.audience, p.id);
        if (receipts.containsKey(k)) return false;
        put(k, p.expiresAt);
        return true;
    }

    private void put(String k, long expiry) {
        receipts.put(k, expiry);
        byExpiry.computeIfAbsent(expiry, x -> new LinkedHashSet<>()).add(k);
    }

    private void purge(long now) {
        Iterator<Map.Entry<Long, Set<String>>> it = byExpiry.headMap(now, true).entrySet().iterator();
        while (it.hasNext()) {
            for (String k : it.next().getValue()) receipts.remove(k);
            it.remove();
        }
    }

    int size() { return receipts.size(); }

    // ---------------------------------------------------------------- persistence

    Object exportClock() { return seen == null ? Json.NULL : (Object) seen; }

    List<Object> exportReceipts() {
        List<Object> out = new ArrayList<>();
        for (Map.Entry<Long, Set<String>> e : byExpiry.entrySet()) {
            for (String k : e.getValue()) {
                String[] parts = k.split("\n", -1);
                out.add(Json.list(parts[0], parts[1], parts[2], e.getKey()));
            }
        }
        return out;
    }

    static ReplayState restore(Object clock, Object receiptList) {
        ReplayState s = new ReplayState();
        if (clock != Json.NULL) {
            if (!Codec.isMillis(clock)) throw new IllegalArgumentException("invalid exported clock");
            s.seen = (Long) clock;
        }
        if (!(receiptList instanceof List)) throw new IllegalArgumentException("invalid exported receipts");
        for (Object r : (List<?>) receiptList) {
            if (!(r instanceof List) || ((List<?>) r).size() != 4) throw new IllegalArgumentException("invalid exported receipt");
            List<?> a = (List<?>) r;
            if (!Codec.isIdentifier(a.get(0)) || !Codec.isIdentifier(a.get(1)) || Codec.canonical(a.get(2), 24, 24) == null
                || !Codec.isMillis(a.get(3))) throw new IllegalArgumentException("invalid exported receipt");
            String k = key((String) a.get(0), (String) a.get(1), (String) a.get(2));
            if (s.receipts.containsKey(k)) throw new IllegalArgumentException("duplicate exported receipt");
            s.put(k, (Long) a.get(3));
        }
        return s;
    }
}
