// Package huaproof is the Go native port of the trust core of the HUA Proof library.
// Every status, reason and check order follows the JavaScript reference (library/src).
package huaproof

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"strconv"
)

// MaxSafeInteger is JavaScript's Number.MAX_SAFE_INTEGER (2^53 - 1).
const MaxSafeInteger int64 = 1<<53 - 1

const (
	maxPayload = 65_536
	maxPacket  = 120_000
	maxTTL     = 86_400_000
	clockSlack = 30_000
)

var errFormat = errors.New("huaproof: invalid input")

// Roles lists the roles accepted by the reference, in its order.
var Roles = []string{"service", "installation", "device", "agent"}

func isRole(x string) bool {
	switch x {
	case "service", "installation", "device", "agent":
		return true
	}
	return false
}

func isAlnum(c byte) bool {
	return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
}

// isIdentifier mirrors /^[A-Za-z0-9][A-Za-z0-9._:/@-]{0,127}$/ (JavaScript, no flags).
func isIdentifier(x string) bool {
	if len(x) < 1 || len(x) > 128 || !isAlnum(x[0]) {
		return false
	}
	for i := 1; i < len(x); i++ {
		c := x[i]
		if !isAlnum(c) && c != '.' && c != '_' && c != ':' && c != '/' && c != '@' && c != '-' {
			return false
		}
	}
	return true
}

func identifier(x, label string) error {
	if !isIdentifier(x) {
		return errors.New("huaproof: invalid " + label)
	}
	return nil
}

func roleName(x string) error {
	if !isRole(x) {
		return errors.New("huaproof: invalid role")
	}
	return nil
}

func millis(x int64, label string) error {
	if x < 0 || x > MaxSafeInteger {
		return errors.New("huaproof: invalid " + label)
	}
	return nil
}

// utf16Len is JavaScript's String.prototype.length for the string read as UTF-8.
func utf16Len(s string) int {
	n := 0
	for _, r := range s {
		if r >= 0x10000 {
			n += 2
		} else {
			n++
		}
	}
	return n
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func digest(b []byte) string {
	h := sha256.Sum256(b)
	return b64(h[:])
}

func ceilFourThirds(max int) int { return (max*4 + 2) / 3 }

// canonicalB64 mirrors proof.mjs canonicalB64: strict alphabet, no padding, decoded length in
// [min,max], and the re-encoding must give back exactly the received text.
func canonicalB64(x string, min, max int) ([]byte, error) {
	if utf16Len(x) > ceilFourThirds(max) || len(x) == 0 {
		return nil, errFormat
	}
	for i := 0; i < len(x); i++ {
		c := x[i]
		if !isAlnum(c) && c != '-' && c != '_' {
			return nil, errFormat
		}
	}
	b, err := base64.RawURLEncoding.DecodeString(x)
	if err != nil || len(b) < min || len(b) > max || b64(b) != x {
		return nil, errFormat
	}
	return b, nil
}

// ---------------------------------------------------------------------------------------------
// Strict canonical JSON reader.
//
// The reference accepts a document only if JSON.stringify(JSON.parse(bytes)) reproduces the bytes
// exactly, and then checks every field by type. For the shapes used by the core (arrays of ASCII
// identifiers or base64url strings, safe non-negative integers and null), this is equivalent to
// the grammar below: compact arrays, canonical decimal integers without sign, fraction or exponent
// in [0, 2^53-1], strings of printable ASCII without quote or backslash, and null. Any other byte
// sequence is either rejected by the round trip or by a later field check, with the same verdict.

type jvKind int

const (
	jvNull jvKind = iota
	jvInt
	jvString
	jvArray
)

type jv struct {
	kind jvKind
	i    int64
	s    string
	a    []jv
}

func parseCanonical(b []byte, maxDepth int) (jv, error) {
	p := &cparser{b: b}
	v, err := p.value(maxDepth)
	if err != nil {
		return jv{}, err
	}
	if p.pos != len(b) {
		return jv{}, errFormat
	}
	return v, nil
}

type cparser struct {
	b   []byte
	pos int
}

func (p *cparser) value(depth int) (jv, error) {
	if p.pos >= len(p.b) {
		return jv{}, errFormat
	}
	c := p.b[p.pos]
	switch {
	case c == '[':
		if depth <= 0 {
			return jv{}, errFormat
		}
		p.pos++
		out := jv{kind: jvArray, a: []jv{}}
		if p.pos < len(p.b) && p.b[p.pos] == ']' {
			p.pos++
			return out, nil
		}
		for {
			v, err := p.value(depth - 1)
			if err != nil {
				return jv{}, err
			}
			out.a = append(out.a, v)
			if p.pos >= len(p.b) {
				return jv{}, errFormat
			}
			if p.b[p.pos] == ',' {
				p.pos++
				continue
			}
			if p.b[p.pos] == ']' {
				p.pos++
				return out, nil
			}
			return jv{}, errFormat
		}
	case c == '"':
		p.pos++
		start := p.pos
		for p.pos < len(p.b) {
			d := p.b[p.pos]
			if d == '"' {
				s := string(p.b[start:p.pos])
				p.pos++
				return jv{kind: jvString, s: s}, nil
			}
			if d < 0x20 || d > 0x7e || d == '\\' {
				return jv{}, errFormat
			}
			p.pos++
		}
		return jv{}, errFormat
	case c == 'n':
		if p.pos+4 <= len(p.b) && string(p.b[p.pos:p.pos+4]) == "null" {
			p.pos += 4
			return jv{kind: jvNull}, nil
		}
		return jv{}, errFormat
	case c >= '0' && c <= '9':
		start := p.pos
		if c == '0' {
			p.pos++
		} else {
			for p.pos < len(p.b) && p.b[p.pos] >= '0' && p.b[p.pos] <= '9' {
				p.pos++
				if p.pos-start > 16 {
					return jv{}, errFormat
				}
			}
		}
		n, err := strconv.ParseInt(string(p.b[start:p.pos]), 10, 64)
		if err != nil || n > MaxSafeInteger {
			return jv{}, errFormat
		}
		return jv{kind: jvInt, i: n}, nil
	}
	return jv{}, errFormat
}

// ---------------------------------------------------------------------------------------------
// Faithful JSON.parse, used only where the reference reads a value without a canonical check:
// signedByRoster takes `JSON.parse(header).kid` before verifying the packet. The verdict depends
// on whether parsing throws (or yields null), and on the decoded value of an own "kid" property.

type headerKidResult int

const (
	kidThrows    headerKidResult = iota // JSON.parse throws, or the value is null
	kidUndefined                        // no own string "kid": Map.get finds nothing
	kidString                           // an own "kid" whose last occurrence is a string
)

type jsParser struct {
	b   []byte
	pos int
}

func (p *jsParser) ws() {
	for p.pos < len(p.b) {
		switch p.b[p.pos] {
		case ' ', '\t', '\n', '\r':
			p.pos++
		default:
			return
		}
	}
}

func hexVal(c byte) int {
	switch {
	case c >= '0' && c <= '9':
		return int(c - '0')
	case c >= 'a' && c <= 'f':
		return int(c-'a') + 10
	case c >= 'A' && c <= 'F':
		return int(c-'A') + 10
	}
	return -1
}

// str reads a JSON string. ascii reports whether the decoded value is pure ASCII (only such a
// value can equal an identifier or a base64url fingerprint); val is that value when ascii.
func (p *jsParser) str() (val string, ascii bool, err error) {
	p.pos++ // opening quote
	out := make([]byte, 0, 48)
	ascii = true
	for p.pos < len(p.b) {
		c := p.b[p.pos]
		switch {
		case c == '"':
			p.pos++
			return string(out), ascii, nil
		case c == '\\':
			if p.pos+1 >= len(p.b) {
				return "", false, errFormat
			}
			e := p.b[p.pos+1]
			p.pos += 2
			switch e {
			case '"', '\\', '/':
				out = append(out, e)
			case 'b':
				out = append(out, '\b')
			case 'f':
				out = append(out, '\f')
			case 'n':
				out = append(out, '\n')
			case 'r':
				out = append(out, '\r')
			case 't':
				out = append(out, '\t')
			case 'u':
				if p.pos+4 > len(p.b) {
					return "", false, errFormat
				}
				v := 0
				for k := 0; k < 4; k++ {
					h := hexVal(p.b[p.pos+k])
					if h < 0 {
						return "", false, errFormat
					}
					v = v<<4 | h
				}
				p.pos += 4
				if v < 0x80 {
					out = append(out, byte(v))
				} else {
					ascii = false
				}
			default:
				return "", false, errFormat
			}
		case c < 0x20:
			return "", false, errFormat
		case c >= 0x80:
			// Bytes decoded by the UTF-8 decoder (invalid ones become U+FFFD): never ASCII, and a
			// following ASCII byte is never swallowed, so the grammar is unaffected.
			ascii = false
			p.pos++
		default:
			out = append(out, c)
			p.pos++
		}
	}
	return "", false, errFormat
}

func (p *jsParser) number() error {
	start := p.pos
	if p.pos < len(p.b) && p.b[p.pos] == '-' {
		p.pos++
	}
	if p.pos >= len(p.b) {
		return errFormat
	}
	if p.b[p.pos] == '0' {
		p.pos++
	} else if p.b[p.pos] >= '1' && p.b[p.pos] <= '9' {
		for p.pos < len(p.b) && p.b[p.pos] >= '0' && p.b[p.pos] <= '9' {
			p.pos++
		}
	} else {
		return errFormat
	}
	if p.pos < len(p.b) && p.b[p.pos] == '.' {
		p.pos++
		d := p.pos
		for p.pos < len(p.b) && p.b[p.pos] >= '0' && p.b[p.pos] <= '9' {
			p.pos++
		}
		if p.pos == d {
			return errFormat
		}
	}
	if p.pos < len(p.b) && (p.b[p.pos] == 'e' || p.b[p.pos] == 'E') {
		p.pos++
		if p.pos < len(p.b) && (p.b[p.pos] == '+' || p.b[p.pos] == '-') {
			p.pos++
		}
		d := p.pos
		for p.pos < len(p.b) && p.b[p.pos] >= '0' && p.b[p.pos] <= '9' {
			p.pos++
		}
		if p.pos == d {
			return errFormat
		}
	}
	if p.pos == start {
		return errFormat
	}
	return nil
}

func (p *jsParser) lit(word string) error {
	if p.pos+len(word) <= len(p.b) && string(p.b[p.pos:p.pos+len(word)]) == word {
		p.pos += len(word)
		return nil
	}
	return errFormat
}

// skip parses any JSON value; isNull reports a top-level literal null.
func (p *jsParser) skip(depth int) (isNull bool, err error) {
	if depth > 10_000 {
		return false, errFormat
	}
	p.ws()
	if p.pos >= len(p.b) {
		return false, errFormat
	}
	switch c := p.b[p.pos]; {
	case c == '{':
		_, _, _, err := p.object(depth)
		return false, err
	case c == '[':
		p.pos++
		p.ws()
		if p.pos < len(p.b) && p.b[p.pos] == ']' {
			p.pos++
			return false, nil
		}
		for {
			if _, err := p.skip(depth + 1); err != nil {
				return false, err
			}
			p.ws()
			if p.pos >= len(p.b) {
				return false, errFormat
			}
			if p.b[p.pos] == ',' {
				p.pos++
				continue
			}
			if p.b[p.pos] == ']' {
				p.pos++
				return false, nil
			}
			return false, errFormat
		}
	case c == '"':
		_, _, err := p.str()
		return false, err
	case c == 't':
		return false, p.lit("true")
	case c == 'f':
		return false, p.lit("false")
	case c == 'n':
		return true, p.lit("null")
	default:
		return false, p.number()
	}
}

// object parses an object and tracks the last occurrence of key "kid".
func (p *jsParser) object(depth int) (hasKid, kidIsASCIIString bool, kid string, err error) {
	p.pos++ // '{'
	p.ws()
	if p.pos < len(p.b) && p.b[p.pos] == '}' {
		p.pos++
		return false, false, "", nil
	}
	for {
		p.ws()
		if p.pos >= len(p.b) || p.b[p.pos] != '"' {
			return false, false, "", errFormat
		}
		key, keyASCII, err := p.str()
		if err != nil {
			return false, false, "", err
		}
		p.ws()
		if p.pos >= len(p.b) || p.b[p.pos] != ':' {
			return false, false, "", errFormat
		}
		p.pos++
		p.ws()
		isKid := keyASCII && key == "kid"
		if isKid && p.pos < len(p.b) && p.b[p.pos] == '"' {
			v, ascii, err := p.str()
			if err != nil {
				return false, false, "", err
			}
			hasKid, kidIsASCIIString, kid = true, ascii, v
			if !ascii {
				kid = ""
			}
		} else {
			if _, err := p.skip(depth + 1); err != nil {
				return false, false, "", err
			}
			if isKid { // last occurrence is not a string
				hasKid, kidIsASCIIString, kid = true, false, ""
			}
		}
		p.ws()
		if p.pos >= len(p.b) {
			return false, false, "", errFormat
		}
		if p.b[p.pos] == ',' {
			p.pos++
			continue
		}
		if p.b[p.pos] == '}' {
			p.pos++
			return hasKid, kidIsASCIIString, kid, nil
		}
		return false, false, "", errFormat
	}
}

// headerKid reproduces `JSON.parse(bytes.toString('utf8')).kid` for the purpose of a Map lookup
// whose keys are ASCII strings. A non-ASCII string can never match, so it reports kidUndefined.
func headerKid(b []byte) (headerKidResult, string) {
	p := &jsParser{b: b}
	p.ws()
	if p.pos < len(p.b) && p.b[p.pos] == '{' {
		hasKid, isASCII, kid, err := p.object(0)
		if err != nil {
			return kidThrows, ""
		}
		p.ws()
		if p.pos != len(p.b) {
			return kidThrows, ""
		}
		if hasKid && isASCII {
			return kidString, kid
		}
		return kidUndefined, ""
	}
	isNull, err := p.skip(0)
	if err != nil {
		return kidThrows, ""
	}
	p.ws()
	if p.pos != len(p.b) {
		return kidThrows, ""
	}
	if isNull {
		return kidThrows, "" // null.kid throws a TypeError
	}
	return kidUndefined, ""
}
