//! Canonical base64url without padding, as `canonicalB64` in `library/src/proof.mjs`.
//!
//! The reference decodes leniently and then requires that re-encoding gives back exactly the
//! received text. A strict decoder that refuses a length of 1 modulo 4 and non-zero trailing bits
//! accepts exactly the same texts.

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// Encodes bytes as base64url without padding.
pub fn encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b = [chunk[0], *chunk.get(1).unwrap_or(&0), *chunk.get(2).unwrap_or(&0)];
        let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
        let chars = chunk.len() + 1;
        for i in 0..chars {
            out.push(ALPHABET[((n >> (18 - 6 * i)) & 63) as usize] as char);
        }
    }
    out
}

fn value(c: u8) -> Option<u32> {
    match c {
        b'A'..=b'Z' => Some((c - b'A') as u32),
        b'a'..=b'z' => Some((c - b'a') as u32 + 26),
        b'0'..=b'9' => Some((c - b'0') as u32 + 52),
        b'-' => Some(62),
        b'_' => Some(63),
        _ => None,
    }
}

/// `canonicalB64(x, min, max)`: returns the decoded bytes, or `None` when the reference would throw.
pub fn canonical(text: &str, min: usize, max: usize) -> Option<Vec<u8>> {
    // x.length > Math.ceil(max*4/3): text is ASCII once it passes the alphabet test, and any
    // non-ASCII text fails that test anyway, so the byte length is an exact substitute here.
    if text.len() > (max * 4).div_ceil(3) || text.is_empty() {
        return None;
    }
    let bytes = text.as_bytes();
    if bytes.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() * 3 / 4);
    for chunk in bytes.chunks(4) {
        let mut n: u32 = 0;
        for (i, &c) in chunk.iter().enumerate() {
            n |= value(c)? << (18 - 6 * i);
        }
        match chunk.len() {
            4 => out.extend_from_slice(&[(n >> 16) as u8, (n >> 8) as u8, n as u8]),
            3 => {
                if n & 0xff != 0 {
                    return None;
                }
                out.extend_from_slice(&[(n >> 16) as u8, (n >> 8) as u8]);
            }
            2 => {
                if n & 0xffff != 0 {
                    return None;
                }
                out.push((n >> 16) as u8);
            }
            _ => return None,
        }
    }
    if out.len() < min || out.len() > max {
        return None;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_refusals() {
        for n in 0..70usize {
            let data: Vec<u8> = (0..n).map(|i| (i * 37 + 11) as u8).collect();
            let t = encode(&data);
            if n > 0 {
                assert_eq!(canonical(&t, 1, 1000).unwrap(), data);
            }
        }
        assert!(canonical("AB==", 1, 10).is_none());
        assert!(canonical("AQ", 1, 10).is_some());
        assert!(canonical("AB", 1, 10).is_none()); // non-zero trailing bits
        assert!(canonical("AC", 1, 10).is_none()); // non-zero trailing bits
        assert!(canonical("A", 1, 10).is_none());
        assert!(canonical("AA+A", 1, 10).is_none());
        assert!(canonical("", 0, 10).is_none());
        assert!(canonical("AAAA", 4, 10).is_none());
    }
}
