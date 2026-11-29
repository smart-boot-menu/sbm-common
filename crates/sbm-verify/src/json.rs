//! Strict JSON parsing for security-relevant files (§4.3.4).
//!
//! `serde_json` silently keeps the last value of a duplicated object key, including
//! inside `BTreeMap` and `Value`. A signed or trusted document with two `sequence`
//! keys could then mean different things to different parsers. The pre-scanner below
//! walks the token stream once, unescapes every object key per RFC 8259, and rejects
//! any key seen twice in the same object before `serde_json` deserializes the bytes.

use alloc::collections::BTreeSet;
use alloc::string::String;
use alloc::vec::Vec;
use serde::de::DeserializeOwned;

use crate::VerifyError;
use sbm_types::SbmErrorCode;

/// Maximum object/array nesting depth accepted by the pre-scanner.
pub const MAX_JSON_DEPTH: usize = 16;

/// Reasons the pre-scanner rejects a document.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JsonScanError {
    TooLarge,
    Syntax,
    TooDeep,
    DuplicateKey,
    InvalidUtf8,
}

/// Parse `bytes` into `T` after the size cap and duplicate-key pre-scan.
/// `T` should be `#[serde(deny_unknown_fields)]`.
pub fn parse_strict_json<T: DeserializeOwned>(
    bytes: &[u8],
    max_bytes: usize,
) -> Result<T, VerifyError> {
    scan_strict_json(bytes, max_bytes).map_err(|e| {
        VerifyError::new(
            SbmErrorCode::InvalidSchema,
            match e {
                JsonScanError::TooLarge => "json exceeds size cap",
                JsonScanError::Syntax => "malformed json",
                JsonScanError::TooDeep => "json nesting too deep",
                JsonScanError::DuplicateKey => "duplicate json object key",
                JsonScanError::InvalidUtf8 => "json is not valid utf-8",
            },
        )
    })?;
    serde_json::from_slice(bytes)
        .map_err(|_| VerifyError::new(SbmErrorCode::InvalidSchema, "json does not match schema"))
}

/// Run only the size cap and pre-scanner.
pub fn scan_strict_json(bytes: &[u8], max_bytes: usize) -> Result<(), JsonScanError> {
    if bytes.len() > max_bytes {
        return Err(JsonScanError::TooLarge);
    }
    let mut scanner = Scanner { b: bytes, i: 0 };
    scanner.ws();
    scanner.value(0)?;
    scanner.ws();
    if scanner.i != bytes.len() {
        return Err(JsonScanError::Syntax);
    }
    Ok(())
}

struct Scanner<'a> {
    b: &'a [u8],
    i: usize,
}

impl Scanner<'_> {
    fn peek(&self) -> Option<u8> {
        self.b.get(self.i).copied()
    }

    fn bump(&mut self) -> Result<u8, JsonScanError> {
        let c = self.peek().ok_or(JsonScanError::Syntax)?;
        self.i += 1;
        Ok(c)
    }

    fn expect(&mut self, c: u8) -> Result<(), JsonScanError> {
        if self.bump()? == c {
            Ok(())
        } else {
            Err(JsonScanError::Syntax)
        }
    }

    fn ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.i += 1;
        }
    }

    fn value(&mut self, depth: usize) -> Result<(), JsonScanError> {
        match self.peek().ok_or(JsonScanError::Syntax)? {
            b'{' => self.object(depth + 1),
            b'[' => self.array(depth + 1),
            b'"' => self.string(false).map(|_| ()),
            b't' => self.literal(b"true"),
            b'f' => self.literal(b"false"),
            b'n' => self.literal(b"null"),
            b'-' | b'0'..=b'9' => self.number(),
            _ => Err(JsonScanError::Syntax),
        }
    }

    fn object(&mut self, depth: usize) -> Result<(), JsonScanError> {
        if depth > MAX_JSON_DEPTH {
            return Err(JsonScanError::TooDeep);
        }
        self.expect(b'{')?;
        let mut keys = BTreeSet::new();
        self.ws();
        if self.peek() == Some(b'}') {
            self.i += 1;
            return Ok(());
        }
        loop {
            self.ws();
            if self.peek() != Some(b'"') {
                return Err(JsonScanError::Syntax);
            }
            let key = self.string(true)?.ok_or(JsonScanError::Syntax)?;
            if !keys.insert(key) {
                return Err(JsonScanError::DuplicateKey);
            }
            self.ws();
            self.expect(b':')?;
            self.ws();
            self.value(depth)?;
            self.ws();
            match self.bump()? {
                b',' => continue,
                b'}' => return Ok(()),
                _ => return Err(JsonScanError::Syntax),
            }
        }
    }

    fn array(&mut self, depth: usize) -> Result<(), JsonScanError> {
        if depth > MAX_JSON_DEPTH {
            return Err(JsonScanError::TooDeep);
        }
        self.expect(b'[')?;
        self.ws();
        if self.peek() == Some(b']') {
            self.i += 1;
            return Ok(());
        }
        loop {
            self.ws();
            self.value(depth)?;
            self.ws();
            match self.bump()? {
                b',' => continue,
                b']' => return Ok(()),
                _ => return Err(JsonScanError::Syntax),
            }
        }
    }

    fn literal(&mut self, word: &[u8]) -> Result<(), JsonScanError> {
        let end = self
            .i
            .checked_add(word.len())
            .ok_or(JsonScanError::Syntax)?;
        if self.b.get(self.i..end) == Some(word) {
            self.i = end;
            Ok(())
        } else {
            Err(JsonScanError::Syntax)
        }
    }

    fn digits(&mut self) -> usize {
        let start = self.i;
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.i += 1;
        }
        self.i - start
    }

    fn number(&mut self) -> Result<(), JsonScanError> {
        if self.peek() == Some(b'-') {
            self.i += 1;
        }
        match self.peek() {
            Some(b'0') => self.i += 1,
            Some(b'1'..=b'9') => {
                self.digits();
            }
            _ => return Err(JsonScanError::Syntax),
        }
        if self.peek() == Some(b'.') {
            self.i += 1;
            if self.digits() == 0 {
                return Err(JsonScanError::Syntax);
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.i += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.i += 1;
            }
            if self.digits() == 0 {
                return Err(JsonScanError::Syntax);
            }
        }
        Ok(())
    }

    fn hex4(&mut self) -> Result<u32, JsonScanError> {
        let mut value = 0u32;
        for _ in 0..4 {
            let c = self.bump()?;
            let digit = match c {
                b'0'..=b'9' => c - b'0',
                b'a'..=b'f' => c - b'a' + 10,
                b'A'..=b'F' => c - b'A' + 10,
                _ => return Err(JsonScanError::Syntax),
            };
            value = (value << 4) | u32::from(digit);
        }
        Ok(value)
    }

    /// Scan a string. When `collect`, return its unescaped contents.
    fn string(&mut self, collect: bool) -> Result<Option<String>, JsonScanError> {
        self.expect(b'"')?;
        let mut out: Vec<u8> = Vec::new();
        loop {
            let c = self.bump()?;
            match c {
                b'"' => break,
                b'\\' => {
                    let ch = match self.bump()? {
                        b'"' => '"',
                        b'\\' => '\\',
                        b'/' => '/',
                        b'b' => '\u{0008}',
                        b'f' => '\u{000c}',
                        b'n' => '\n',
                        b'r' => '\r',
                        b't' => '\t',
                        b'u' => {
                            let hi = self.hex4()?;
                            let code = if (0xD800..0xDC00).contains(&hi) {
                                self.expect(b'\\')?;
                                self.expect(b'u')?;
                                let lo = self.hex4()?;
                                if !(0xDC00..0xE000).contains(&lo) {
                                    return Err(JsonScanError::Syntax);
                                }
                                0x10000 + ((hi - 0xD800) << 10) + (lo - 0xDC00)
                            } else if (0xDC00..0xE000).contains(&hi) {
                                return Err(JsonScanError::Syntax);
                            } else {
                                hi
                            };
                            char::from_u32(code).ok_or(JsonScanError::Syntax)?
                        }
                        _ => return Err(JsonScanError::Syntax),
                    };
                    if collect {
                        let mut tmp = [0u8; 4];
                        out.extend_from_slice(ch.encode_utf8(&mut tmp).as_bytes());
                    }
                }
                0x00..=0x1f => return Err(JsonScanError::Syntax),
                // Non-key string bytes are UTF-8-validated by serde_json afterwards.
                other => {
                    if collect {
                        out.push(other);
                    }
                }
            }
        }
        if collect {
            String::from_utf8(out)
                .map(Some)
                .map_err(|_| JsonScanError::InvalidUtf8)
        } else {
            Ok(None)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::collections::BTreeMap;
    use alloc::format;

    #[test]
    fn accepts_plain_documents() {
        for doc in [
            &br#"{}"#[..],
            br#"[]"#,
            r#" {"a":1,"b":[true,false,null,-0.5e+3],"c":{"d":"xé😀"}} "#.as_bytes(),
            br#""text""#,
            br#"0"#,
        ] {
            assert_eq!(scan_strict_json(doc, 1024), Ok(()), "{:?}", doc);
        }
    }

    #[test]
    fn rejects_duplicate_keys_at_any_depth() {
        assert_eq!(
            scan_strict_json(br#"{"a":1,"a":2}"#, 1024),
            Err(JsonScanError::DuplicateKey)
        );
        assert_eq!(
            scan_strict_json(br#"{"x":{"entries":{"k":1,"k":2}}}"#, 1024),
            Err(JsonScanError::DuplicateKey)
        );
        // Escaped spelling of the same key is still a duplicate.
        assert_eq!(
            scan_strict_json(br#"{"seq":1,"s\u0065q":2}"#, 1024),
            Err(JsonScanError::DuplicateKey)
        );
        // Same key in sibling objects is fine.
        assert_eq!(scan_strict_json(br#"[{"a":1},{"a":2}]"#, 1024), Ok(()));
    }

    #[test]
    fn serde_json_alone_would_accept_duplicates() {
        let doc = br#"{"k":1,"k":2}"#;
        let map: BTreeMap<String, u32> = serde_json::from_slice(doc).unwrap();
        assert_eq!(map["k"], 2);
        assert!(parse_strict_json::<BTreeMap<String, u32>>(doc, 64).is_err());
    }

    #[test]
    fn rejects_malformed_and_oversized_input() {
        for doc in [
            &br#"{"a":1,}"#[..],
            br#"{"a" 1}"#,
            br#"[1,]"#,
            br#"01"#,
            br#"1."#,
            br#"{"a":tru}"#,
            br#""\ud800""#,
            br#""\udc00""#,
            b"\"a\x01\"",
            br#"{} {}"#,
            br#""#,
        ] {
            assert!(scan_strict_json(doc, 1024).is_err(), "{:?}", doc);
        }
        assert_eq!(
            scan_strict_json(br#"{"a":1}"#, 3),
            Err(JsonScanError::TooLarge)
        );
    }

    #[test]
    fn enforces_depth_limit() {
        let ok = format!("{}{}", "[".repeat(16), "]".repeat(16));
        assert_eq!(scan_strict_json(ok.as_bytes(), 1024), Ok(()));
        let deep = format!("{}{}", "[".repeat(17), "]".repeat(17));
        assert_eq!(
            scan_strict_json(deep.as_bytes(), 1024),
            Err(JsonScanError::TooDeep)
        );
    }
}
