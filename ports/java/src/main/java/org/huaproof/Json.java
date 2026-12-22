package org.huaproof;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Small, bounded JSON reader and writer.
 *
 * <p>Values are represented as: {@link Map} (insertion ordered), {@link List}, {@link String}, {@link Long}
 * (safe integers only), {@link Boolean} and {@link #NULL}. The strict reader refuses fractions, exponents,
 * integers outside the JavaScript safe range, "-0", duplicate keys and nesting deeper than {@link #MAX_DEPTH}.
 * The writer reproduces JavaScript {@code JSON.stringify} byte for byte for these values.</p>
 *
 * <p>A separate, lenient scan ({@link #headerKid}) reproduces how JavaScript {@code JSON.parse} reads one
 * property of a header (any JSON grammar, last duplicate wins); it is only used where the reference does that.</p>
 */
public final class Json {
    /** Marker for JSON null (a Java {@code null} is never used as a value). */
    public static final Object NULL = new Object() {
        @Override public String toString() { return "null"; }
    };
    public static final long MAX_SAFE = 9_007_199_254_740_991L;
    static final int MAX_DEPTH = 64;

    private Json() {}

    /** Thrown when a text is not acceptable JSON for the strict reader. */
    public static final class JsonException extends IllegalArgumentException {
        private static final long serialVersionUID = 1L;
        JsonException(String m) { super(m); }
    }

    // ------------------------------------------------------------------ strict reader

    public static Object parse(String text) {
        if (text == null) throw new JsonException("null text");
        Reader r = new Reader(text, false, MAX_DEPTH);
        r.ws();
        Object v = r.value(0);
        r.ws();
        if (r.i != text.length()) throw new JsonException("trailing data");
        return v;
    }

    /** Decodes UTF-8 like Node's Buffer#toString (invalid sequences become U+FFFD) then parses strictly. */
    public static Object parseUtf8(byte[] bytes) {
        return parse(new String(bytes, StandardCharsets.UTF_8));
    }

    // ------------------------------------------------------------------ lenient header scan

    static final Object ABSENT = new Object();

    /**
     * Reads a text exactly as JavaScript {@code JSON.parse} would accept it: any JSON grammar, last duplicate key wins,
     * every number as a {@link Double}. Used where the reference reads untrusted JSON before judging its fields
     * (the export of a journal), so that a strange number is judged as a field instead of failing the whole reading.
     */
    static Object parseLenient(String text) {
        if (text == null) throw new JsonException("null text");
        Reader r = new Reader(text, true, 100_000);
        r.ws();
        Object v = r.value(0);
        r.ws();
        if (r.i != text.length()) throw new JsonException("trailing data");
        return v;
    }

    /**
     * Mirrors {@code JSON.parse(text).kid} in JavaScript. Throws if JSON.parse would throw or if the value is
     * {@code null} (property access on null throws). Returns the kid value when the top-level value is an
     * object holding it (last duplicate wins), {@link #ABSENT} otherwise. Non-string kids are returned as a
     * placeholder that is never equal to a fingerprint.
     */
    static Object headerKid(String text) {
        Reader r = new Reader(text, true, 100_000);
        r.ws();
        Object v = r.value(0);
        r.ws();
        if (r.i != text.length()) throw new JsonException("trailing data");
        if (v == NULL) throw new JsonException("property of null");
        if (v instanceof Map) {
            Object kid = ((Map<?, ?>) v).get("kid");
            return kid == null ? ABSENT : kid;
        }
        return ABSENT;
    }

    private static final class Reader {
        final String s;
        final boolean lenient;
        final int maxDepth;
        int i;

        Reader(String s, boolean lenient, int maxDepth) { this.s = s; this.lenient = lenient; this.maxDepth = maxDepth; }

        void ws() {
            while (i < s.length()) {
                char c = s.charAt(i);
                if (c == ' ' || c == '\t' || c == '\n' || c == '\r') i++; else break;
            }
        }

        JsonException err(String m) { return new JsonException(m + " at " + i); }

        Object value(int depth) {
            if (depth > maxDepth) throw err("too deep");
            if (i >= s.length()) throw err("unexpected end");
            char c = s.charAt(i);
            switch (c) {
                case '{': return object(depth);
                case '[': return array(depth);
                case '"': return string();
                case 't': literal("true"); return Boolean.TRUE;
                case 'f': literal("false"); return Boolean.FALSE;
                case 'n': literal("null"); return NULL;
                default:
                    if (c == '-' || (c >= '0' && c <= '9')) return number();
                    throw err("unexpected character");
            }
        }

        void literal(String w) {
            if (!s.startsWith(w, i)) throw err("bad literal");
            i += w.length();
        }

        Map<String, Object> object(int depth) {
            i++;
            Map<String, Object> m = new LinkedHashMap<>();
            ws();
            if (i < s.length() && s.charAt(i) == '}') { i++; return m; }
            while (true) {
                ws();
                if (i >= s.length() || s.charAt(i) != '"') throw err("expected key");
                String k = string();
                ws();
                if (i >= s.length() || s.charAt(i) != ':') throw err("expected colon");
                i++;
                ws();
                Object v = value(depth + 1);
                if (m.containsKey(k)) {
                    if (!lenient) throw err("duplicate key");
                }
                m.put(k, v);
                ws();
                if (i >= s.length()) throw err("unexpected end");
                char c = s.charAt(i++);
                if (c == '}') return m;
                if (c != ',') throw err("expected comma");
            }
        }

        List<Object> array(int depth) {
            i++;
            List<Object> a = new ArrayList<>();
            ws();
            if (i < s.length() && s.charAt(i) == ']') { i++; return a; }
            while (true) {
                ws();
                a.add(value(depth + 1));
                ws();
                if (i >= s.length()) throw err("unexpected end");
                char c = s.charAt(i++);
                if (c == ']') return a;
                if (c != ',') throw err("expected comma");
            }
        }

        String string() {
            i++;
            StringBuilder b = new StringBuilder();
            while (true) {
                if (i >= s.length()) throw err("unterminated string");
                char c = s.charAt(i++);
                if (c == '"') return b.toString();
                if (c < 0x20) throw err("control character in string");
                if (c != '\\') { b.append(c); continue; }
                if (i >= s.length()) throw err("bad escape");
                char e = s.charAt(i++);
                switch (e) {
                    case '"': b.append('"'); break;
                    case '\\': b.append('\\'); break;
                    case '/': b.append('/'); break;
                    case 'b': b.append('\b'); break;
                    case 'f': b.append('\f'); break;
                    case 'n': b.append('\n'); break;
                    case 'r': b.append('\r'); break;
                    case 't': b.append('\t'); break;
                    case 'u': {
                        if (i + 4 > s.length()) throw err("bad unicode escape");
                        int v = 0;
                        for (int k = 0; k < 4; k++) {
                            int d = Character.digit(s.charAt(i + k), 16);
                            char h = s.charAt(i + k);
                            boolean hex = (h >= '0' && h <= '9') || (h >= 'a' && h <= 'f') || (h >= 'A' && h <= 'F');
                            if (!hex || d < 0) throw err("bad unicode escape");
                            v = v * 16 + d;
                        }
                        i += 4;
                        b.append((char) v);
                        break;
                    }
                    default: throw err("bad escape");
                }
            }
        }

        Object number() {
            int start = i;
            boolean neg = false;
            if (s.charAt(i) == '-') { neg = true; i++; }
            if (i >= s.length()) throw err("bad number");
            char c = s.charAt(i);
            if (c == '0') {
                i++;
            } else if (c >= '1' && c <= '9') {
                while (i < s.length() && isDigit(s.charAt(i))) i++;
            } else throw err("bad number");
            boolean integral = true;
            if (i < s.length() && s.charAt(i) == '.') {
                integral = false;
                i++;
                int d = i;
                while (i < s.length() && isDigit(s.charAt(i))) i++;
                if (i == d) throw err("bad fraction");
            }
            if (i < s.length() && (s.charAt(i) == 'e' || s.charAt(i) == 'E')) {
                integral = false;
                i++;
                if (i < s.length() && (s.charAt(i) == '+' || s.charAt(i) == '-')) i++;
                int d = i;
                while (i < s.length() && isDigit(s.charAt(i))) i++;
                if (i == d) throw err("bad exponent");
            }
            String lit = s.substring(start, i);
            if (lenient) {
                // Value is irrelevant in the lenient scan; only the grammar matters.
                return Double.valueOf(lit);
            }
            if (!integral) throw new JsonException("fractions and exponents are not accepted");
            if (neg && lit.equals("-0")) throw new JsonException("negative zero is not accepted");
            String digits = neg ? lit.substring(1) : lit;
            if (digits.length() > 16) throw new JsonException("unsafe integer");
            long v = Long.parseLong(digits);
            if (v > MAX_SAFE) throw new JsonException("unsafe integer");
            return neg ? -v : v;
        }

        static boolean isDigit(char c) { return c >= '0' && c <= '9'; }
    }

    // ------------------------------------------------------------------ writer (JSON.stringify)

    public static String stringify(Object v) {
        StringBuilder b = new StringBuilder();
        write(b, v, 0);
        return b.toString();
    }

    public static byte[] stringifyUtf8(Object v) {
        return stringify(v).getBytes(StandardCharsets.UTF_8);
    }

    private static void write(StringBuilder b, Object v, int depth) {
        if (depth > 1000) throw new IllegalArgumentException("value too deep");
        if (v == null || v == NULL) { b.append("null"); return; }
        if (v instanceof String) { quote(b, (String) v); return; }
        if (v instanceof Boolean) { b.append(((Boolean) v) ? "true" : "false"); return; }
        if (v instanceof Long || v instanceof Integer) {
            long n = ((Number) v).longValue();
            if (n > MAX_SAFE || n < -MAX_SAFE) throw new IllegalArgumentException("unsafe integer");
            b.append(n);
            return;
        }
        if (v instanceof List) {
            b.append('[');
            boolean first = true;
            for (Object x : (List<?>) v) {
                if (!first) b.append(',');
                first = false;
                write(b, x, depth + 1);
            }
            b.append(']');
            return;
        }
        if (v instanceof Map) {
            b.append('{');
            boolean first = true;
            for (Map.Entry<?, ?> e : ((Map<?, ?>) v).entrySet()) {
                if (!(e.getKey() instanceof String)) throw new IllegalArgumentException("object keys must be strings");
                if (!first) b.append(',');
                first = false;
                quote(b, (String) e.getKey());
                b.append(':');
                write(b, e.getValue(), depth + 1);
            }
            b.append('}');
            return;
        }
        throw new IllegalArgumentException("unsupported JSON value: " + v.getClass().getName());
    }

    private static final char[] HEX = "0123456789abcdef".toCharArray();

    private static void quote(StringBuilder b, String s) {
        b.append('"');
        int n = s.length();
        for (int k = 0; k < n; k++) {
            char c = s.charAt(k);
            switch (c) {
                case '"': b.append("\\\""); continue;
                case '\\': b.append("\\\\"); continue;
                case '\b': b.append("\\b"); continue;
                case '\f': b.append("\\f"); continue;
                case '\n': b.append("\\n"); continue;
                case '\r': b.append("\\r"); continue;
                case '\t': b.append("\\t"); continue;
                default: break;
            }
            if (c < 0x20) { hex4(b, c); continue; }
            if (Character.isHighSurrogate(c)) {
                if (k + 1 < n && Character.isLowSurrogate(s.charAt(k + 1))) {
                    b.append(c).append(s.charAt(k + 1));
                    k++;
                } else hex4(b, c);
                continue;
            }
            if (Character.isLowSurrogate(c)) { hex4(b, c); continue; }
            b.append(c);
        }
        b.append('"');
    }

    private static void hex4(StringBuilder b, char c) {
        b.append("\\u").append(HEX[(c >> 12) & 15]).append(HEX[(c >> 8) & 15]).append(HEX[(c >> 4) & 15]).append(HEX[c & 15]);
    }

    // ------------------------------------------------------------------ small typed accessors

    static List<Object> list(Object... xs) {
        List<Object> l = new ArrayList<>(xs.length);
        Collections.addAll(l, xs);
        return l;
    }
}
