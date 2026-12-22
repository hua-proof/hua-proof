using System.Globalization;
using System.Security.Cryptography;
using System.Text;

namespace HuaProof;

/// <summary>Constants shared with the reference implementation (library/src/proof.mjs, pq.mjs, trust.mjs).</summary>
internal static class Limits
{
    public const int MaxPayload = 65_536;
    public const int MaxPacket = 120_000;
    public const int MaxPacketV2 = 125_000;
    public const long MaxTtl = 86_400_000;
    public const long FutureSkewMs = 30_000;
    public const long ClockSlackMs = 30_000;
    public const long MaxSafeInteger = 9_007_199_254_740_991; // 2^53 - 1
    public const int MaxTrustEntries = 256;
    public const int MaxClosedSubjects = 256;
    public const int MaxAuthorities = 7;
}

/// <summary>Strict base64url (RFC 4648 §5, no padding) with the reference's canonical re-encoding rule.</summary>
internal static class B64
{
    private const string Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    private static readonly byte[] Reverse = BuildReverse();
    private const byte Invalid = 0xFF;

    private static byte[] BuildReverse()
    {
        var r = new byte[128];
        Array.Fill(r, Invalid);
        for (int i = 0; i < Alphabet.Length; i++) r[Alphabet[i]] = (byte)i;
        return r;
    }

    public static string Encode(ReadOnlySpan<byte> data)
    {
        var sb = new StringBuilder((data.Length * 4 + 2) / 3);
        int i = 0;
        for (; i + 3 <= data.Length; i += 3)
        {
            int n = (data[i] << 16) | (data[i + 1] << 8) | data[i + 2];
            sb.Append(Alphabet[(n >> 18) & 63]).Append(Alphabet[(n >> 12) & 63])
              .Append(Alphabet[(n >> 6) & 63]).Append(Alphabet[n & 63]);
        }
        int rest = data.Length - i;
        if (rest == 1)
        {
            int n = data[i] << 16;
            sb.Append(Alphabet[(n >> 18) & 63]).Append(Alphabet[(n >> 12) & 63]);
        }
        else if (rest == 2)
        {
            int n = (data[i] << 16) | (data[i + 1] << 8);
            sb.Append(Alphabet[(n >> 18) & 63]).Append(Alphabet[(n >> 12) & 63]).Append(Alphabet[(n >> 6) & 63]);
        }
        return sb.ToString();
    }

    /// <summary>
    /// Mirrors canonicalB64(x,min,max) of proof.mjs: alphabet only, no padding, decoded length within
    /// [min,max], and re-encoding must give back exactly the received text. Returns null when invalid.
    /// </summary>
    public static byte[]? TryCanonical(string? x, int min, int max)
    {
        if (x is null || x.Length == 0) return null;
        long maxChars = ((long)max * 4 + 2) / 3; // Math.ceil(max*4/3)
        if (x.Length > maxChars) return null;
        foreach (char c in x)
            if (c >= 128 || Reverse[c] == Invalid) return null;
        if (x.Length % 4 == 1) return null; // Node would drop the stray symbol; re-encoding then differs.
        int full = x.Length / 4, rem = x.Length % 4;
        int outLen = full * 3 + (rem == 0 ? 0 : rem - 1);
        if (outLen < min || outLen > max) return null;
        var output = new byte[outLen];
        int o = 0, k = 0;
        for (int g = 0; g < full; g++, k += 4)
        {
            int n = (Reverse[x[k]] << 18) | (Reverse[x[k + 1]] << 12) | (Reverse[x[k + 2]] << 6) | Reverse[x[k + 3]];
            output[o++] = (byte)(n >> 16); output[o++] = (byte)(n >> 8); output[o++] = (byte)n;
        }
        if (rem == 2)
        {
            int a = Reverse[x[k]], b = Reverse[x[k + 1]];
            if ((b & 0x0F) != 0) return null; // unused bits must be zero (canonical)
            output[o] = (byte)((a << 2) | (b >> 4));
        }
        else if (rem == 3)
        {
            int a = Reverse[x[k]], b = Reverse[x[k + 1]], c = Reverse[x[k + 2]];
            if ((c & 0x03) != 0) return null;
            output[o++] = (byte)((a << 2) | (b >> 4));
            output[o] = (byte)(((b & 0x0F) << 4) | (c >> 2));
        }
        return output;
    }

    public static byte[] Canonical(string? x, int min, int max, string label)
        => TryCanonical(x, min, max) ?? throw new ArgumentException("invalid or noncanonical base64url " + label, label);

    public static string Sha256(ReadOnlySpan<byte> data) => Encode(SHA256.HashData(data));
}

/// <summary>Identifier, role and time rules of proof.mjs.</summary>
public static class Rules
{
    /// <summary>The four roles accepted by the reference.</summary>
    public static readonly IReadOnlyList<string> Roles = new[] { "service", "installation", "device", "agent" };

    /// <summary>1 to 128 ASCII characters: first alphanumeric, then alphanumerics or . _ : / @ -</summary>
    public static bool IsIdentifier(string? x)
    {
        if (x is null || x.Length < 1 || x.Length > 128) return false;
        for (int i = 0; i < x.Length; i++)
        {
            char c = x[i];
            bool alnum = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9');
            if (alnum) continue;
            if (i == 0) return false;
            if (c != '.' && c != '_' && c != ':' && c != '/' && c != '@' && c != '-') return false;
        }
        return true;
    }

    public static bool IsRole(string? x) => x is "service" or "installation" or "device" or "agent";

    /// <summary>Safe non-negative integer (0..2^53-1), like Number.isSafeInteger(x) &amp;&amp; x &gt;= 0.</summary>
    public static bool IsMillis(long x) => x >= 0 && x <= Limits.MaxSafeInteger;

    internal static string Identifier(string? x, string label)
        => IsIdentifier(x) ? x! : throw new ArgumentException("invalid " + label, label);

    internal static string Role(string? x)
        => IsRole(x) ? x! : throw new ArgumentException("invalid role", "role");

    internal static long Millis(long x, string label = "time")
        => IsMillis(x) ? x : throw new ArgumentException("invalid " + label, label);

    internal static long NowMillis() => DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();

    internal static string Nonce() => B64.Encode(RandomNumberGenerator.GetBytes(24));
}

// ---------------------------------------------------------------------------------------------
// A JSON.parse-compatible reader and a JSON.stringify-compatible writer for the shapes the
// protocol uses. JSON.parse semantics: RFC 8259 grammar, whitespace = space/tab/LF/CR, duplicate
// keys keep the last value, any nesting depth (we bound it at 512, far above anything that fits in
// a 256-byte header; deeper values never pass the later shape checks anyway).
// ---------------------------------------------------------------------------------------------

internal abstract class JsValue { }
internal sealed class JsNull : JsValue { public static readonly JsNull Instance = new(); }
internal sealed class JsBool : JsValue { public bool Value; public JsBool(bool v) => Value = v; }
internal sealed class JsNumber : JsValue
{
    public readonly string Raw;
    public JsNumber(string raw) => Raw = raw;

    /// <summary>
    /// The value when the literal is the canonical decimal of a safe non-negative integer (exactly
    /// what JSON.stringify would print for it). Any other number (fraction, exponent, sign, leading
    /// zero, beyond 2^53-1) yields null: either JSON.stringify would print it differently, or the
    /// protocol's later integer checks would reject it, so every caller treats null as invalid.
    /// </summary>
    public long? SafeInteger
    {
        get
        {
            if (Raw.Length == 0 || Raw.Length > 16) return null;
            if (Raw.Length > 1 && Raw[0] == '0') return null;
            foreach (char c in Raw) if (c < '0' || c > '9') return null;
            long v = long.Parse(Raw, NumberStyles.None, CultureInfo.InvariantCulture);
            return v <= Limits.MaxSafeInteger ? v : null;
        }
    }
}
internal sealed class JsString : JsValue { public readonly string Value; public JsString(string v) => Value = v; }
internal sealed class JsArray : JsValue { public readonly List<JsValue> Items = new(); }
internal sealed class JsObject : JsValue { public readonly Dictionary<string, JsValue> Props = new(StringComparer.Ordinal); }

internal static class JsJson
{
    private const int MaxDepth = 512;
    private static readonly UTF8Encoding Utf8Lenient = new(false, false); // U+FFFD replacement, like Buffer.toString('utf8')

    /// <summary>JSON.parse(Buffer.toString('utf8')); null when JSON.parse would throw.</summary>
    public static JsValue? TryParseUtf8(ReadOnlySpan<byte> bytes) => TryParse(Utf8Lenient.GetString(bytes));

    public static JsValue? TryParse(string text)
    {
        int pos = 0;
        var v = ParseValue(text, ref pos, 0);
        if (v is null) return null;
        SkipWs(text, ref pos);
        return pos == text.Length ? v : null;
    }

    private static void SkipWs(string s, ref int p)
    {
        while (p < s.Length && (s[p] == ' ' || s[p] == '\t' || s[p] == '\n' || s[p] == '\r')) p++;
    }

    private static JsValue? ParseValue(string s, ref int p, int depth)
    {
        if (depth > MaxDepth) return null;
        SkipWs(s, ref p);
        if (p >= s.Length) return null;
        char c = s[p];
        switch (c)
        {
            case '{':
            {
                p++;
                var obj = new JsObject();
                SkipWs(s, ref p);
                if (p < s.Length && s[p] == '}') { p++; return obj; }
                while (true)
                {
                    SkipWs(s, ref p);
                    if (p >= s.Length || s[p] != '"') return null;
                    var key = ParseString(s, ref p);
                    if (key is null) return null;
                    SkipWs(s, ref p);
                    if (p >= s.Length || s[p] != ':') return null;
                    p++;
                    var val = ParseValue(s, ref p, depth + 1);
                    if (val is null) return null;
                    obj.Props[key] = val; // last duplicate wins, as in JSON.parse
                    SkipWs(s, ref p);
                    if (p >= s.Length) return null;
                    if (s[p] == ',') { p++; continue; }
                    if (s[p] == '}') { p++; return obj; }
                    return null;
                }
            }
            case '[':
            {
                p++;
                var arr = new JsArray();
                SkipWs(s, ref p);
                if (p < s.Length && s[p] == ']') { p++; return arr; }
                while (true)
                {
                    var val = ParseValue(s, ref p, depth + 1);
                    if (val is null) return null;
                    arr.Items.Add(val);
                    SkipWs(s, ref p);
                    if (p >= s.Length) return null;
                    if (s[p] == ',') { p++; continue; }
                    if (s[p] == ']') { p++; return arr; }
                    return null;
                }
            }
            case '"':
            {
                var str = ParseString(s, ref p);
                return str is null ? null : new JsString(str);
            }
            case 't': return Literal(s, ref p, "true") ? new JsBool(true) : null;
            case 'f': return Literal(s, ref p, "false") ? new JsBool(false) : null;
            case 'n': return Literal(s, ref p, "null") ? JsNull.Instance : null;
            default:
                return ParseNumber(s, ref p);
        }
    }

    private static bool Literal(string s, ref int p, string word)
    {
        if (p + word.Length > s.Length || string.CompareOrdinal(s, p, word, 0, word.Length) != 0) return false;
        p += word.Length;
        return true;
    }

    private static JsNumber? ParseNumber(string s, ref int p)
    {
        int start = p;
        if (p < s.Length && s[p] == '-') p++;
        if (p >= s.Length) return null;
        if (s[p] == '0') p++;
        else if (s[p] >= '1' && s[p] <= '9') { while (p < s.Length && char.IsAsciiDigit(s[p])) p++; }
        else return null;
        if (p < s.Length && s[p] == '.')
        {
            p++;
            if (p >= s.Length || !char.IsAsciiDigit(s[p])) return null;
            while (p < s.Length && char.IsAsciiDigit(s[p])) p++;
        }
        if (p < s.Length && (s[p] == 'e' || s[p] == 'E'))
        {
            p++;
            if (p < s.Length && (s[p] == '+' || s[p] == '-')) p++;
            if (p >= s.Length || !char.IsAsciiDigit(s[p])) return null;
            while (p < s.Length && char.IsAsciiDigit(s[p])) p++;
        }
        return new JsNumber(s.Substring(start, p - start));
    }

    private static string? ParseString(string s, ref int p)
    {
        p++; // opening quote
        var sb = new StringBuilder();
        while (true)
        {
            if (p >= s.Length) return null;
            char c = s[p++];
            if (c == '"') return sb.ToString();
            if (c < 0x20) return null;
            if (c != '\\') { sb.Append(c); continue; }
            if (p >= s.Length) return null;
            char e = s[p++];
            switch (e)
            {
                case '"': sb.Append('"'); break;
                case '\\': sb.Append('\\'); break;
                case '/': sb.Append('/'); break;
                case 'b': sb.Append('\b'); break;
                case 'f': sb.Append('\f'); break;
                case 'n': sb.Append('\n'); break;
                case 'r': sb.Append('\r'); break;
                case 't': sb.Append('\t'); break;
                case 'u':
                    if (p + 4 > s.Length) return null;
                    int v = 0;
                    for (int i = 0; i < 4; i++)
                    {
                        int h = HexVal(s[p + i]);
                        if (h < 0) return null;
                        v = (v << 4) | h;
                    }
                    p += 4;
                    sb.Append((char)v); // lone surrogates are kept, as in JavaScript strings
                    break;
                default: return null;
            }
        }
    }

    private static int HexVal(char c) => c switch
    {
        >= '0' and <= '9' => c - '0',
        >= 'a' and <= 'f' => c - 'a' + 10,
        >= 'A' and <= 'F' => c - 'A' + 10,
        _ => -1,
    };

    /// <summary>
    /// JSON.stringify for arrays, strings, null, booleans and canonical safe non-negative integers.
    /// Returns null for values outside that set (objects, other numbers): the protocol rejects them in
    /// every place a canonical check is made, so "cannot be canonical" and "rejected later" coincide.
    /// </summary>
    public static string? TryStringify(JsValue v)
    {
        var sb = new StringBuilder();
        return Write(sb, v, 0) ? sb.ToString() : null;
    }

    private static bool Write(StringBuilder sb, JsValue v, int depth)
    {
        if (depth > MaxDepth) return false;
        switch (v)
        {
            case JsNull: sb.Append("null"); return true;
            case JsBool b: sb.Append(b.Value ? "true" : "false"); return true;
            case JsNumber n:
                if (n.SafeInteger is null) return false;
                sb.Append(n.Raw); return true;
            case JsString str: WriteString(sb, str.Value); return true;
            case JsArray a:
                sb.Append('[');
                for (int i = 0; i < a.Items.Count; i++)
                {
                    if (i > 0) sb.Append(',');
                    if (!Write(sb, a.Items[i], depth + 1)) return false;
                }
                sb.Append(']');
                return true;
            default: return false;
        }
    }

    /// <summary>Well-formed JSON.stringify string quoting (ES2019).</summary>
    public static void WriteString(StringBuilder sb, string s)
    {
        sb.Append('"');
        for (int i = 0; i < s.Length; i++)
        {
            char c = s[i];
            switch (c)
            {
                case '"': sb.Append("\\\""); break;
                case '\\': sb.Append("\\\\"); break;
                case '\b': sb.Append("\\b"); break;
                case '\f': sb.Append("\\f"); break;
                case '\n': sb.Append("\\n"); break;
                case '\r': sb.Append("\\r"); break;
                case '\t': sb.Append("\\t"); break;
                default:
                    if (c < 0x20) sb.Append("\\u").Append(((int)c).ToString("x4", CultureInfo.InvariantCulture));
                    else if (char.IsHighSurrogate(c) && i + 1 < s.Length && char.IsLowSurrogate(s[i + 1])) { sb.Append(c).Append(s[i + 1]); i++; }
                    else if (char.IsSurrogate(c)) sb.Append("\\u").Append(((int)c).ToString("x4", CultureInfo.InvariantCulture));
                    else sb.Append(c);
                    break;
            }
        }
        sb.Append('"');
    }

    public static string Quote(string s) { var sb = new StringBuilder(); WriteString(sb, s); return sb.ToString(); }

    /// <summary>Parses bytes and returns the value only if the bytes are exactly JSON.stringify(value).</summary>
    public static JsValue? TryCanonicalUtf8(ReadOnlySpan<byte> bytes)
    {
        var v = TryParseUtf8(bytes);
        if (v is null) return null;
        var text = TryStringify(v);
        if (text is null) return null;
        var again = Encoding.UTF8.GetBytes(text); // well-formed stringify output has no lone surrogates
        return bytes.SequenceEqual(again) ? v : null;
    }
}
