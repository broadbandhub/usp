//! Protocol Buffers wire format, by hand.
//!
//! USP needs a few dozen message types, all simple. A generated codec
//! (prost and its build-time protoc) would cost more binary than the whole
//! app, so messages are written field by field with `Writer` and read
//! with `fields`, which walks one message level without a schema. Field
//! numbers come from usp-msg-1-5.proto and usp-record-1-5.proto.

/// A field's value as it sits on the wire. Proto3 scalars this library uses
/// are varints (bool, enum, uint), fixed32 (USP error codes) and
/// length-delimited (string, bytes, sub-message, map entry).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Value<'a> {
    Varint(u64),
    Fixed32(u32),
    Fixed64(u64),
    Bytes(&'a [u8]),
}

impl<'a> Value<'a> {
    pub fn bytes(self) -> &'a [u8] {
        match self {
            Value::Bytes(b) => b,
            _ => &[],
        }
    }

    /// A string field; invalid UTF-8 reads as empty, which every caller
    /// treats as absent.
    pub fn str(self) -> &'a str {
        std::str::from_utf8(self.bytes()).unwrap_or("")
    }

    pub fn uint(self) -> u64 {
        match self {
            Value::Varint(v) | Value::Fixed64(v) => v,
            Value::Fixed32(v) => v.into(),
            Value::Bytes(_) => 0,
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct Malformed;

fn varint(buf: &[u8], pos: &mut usize) -> Result<u64, Malformed> {
    let mut v = 0u64;
    for shift in (0..64).step_by(7) {
        let b = *buf.get(*pos).ok_or(Malformed)?;
        *pos += 1;
        v |= u64::from(b & 0x7f) << shift;
        if b & 0x80 == 0 {
            return Ok(v);
        }
    }
    Err(Malformed)
}

fn take<'a>(buf: &'a [u8], pos: &mut usize, n: usize) -> Result<&'a [u8], Malformed> {
    let end = pos.checked_add(n).ok_or(Malformed)?;
    let s = buf.get(*pos..end).ok_or(Malformed)?;
    *pos = end;
    Ok(s)
}

/// Every field of one message, in wire order. Repeated fields appear once
/// per element; callers pick the numbers they know and skip the rest, as
/// proto3 requires.
pub fn fields(buf: &[u8]) -> Result<Vec<(u32, Value<'_>)>, Malformed> {
    let mut out = Vec::new();
    let mut pos = 0;
    while pos < buf.len() {
        let key = varint(buf, &mut pos)?;
        let num = u32::try_from(key >> 3).map_err(|_| Malformed)?;
        let v = match key & 7 {
            0 => Value::Varint(varint(buf, &mut pos)?),
            1 => Value::Fixed64(u64::from_le_bytes(
                take(buf, &mut pos, 8)?.try_into().unwrap(),
            )),
            2 => {
                let n = usize::try_from(varint(buf, &mut pos)?).map_err(|_| Malformed)?;
                Value::Bytes(take(buf, &mut pos, n)?)
            }
            5 => Value::Fixed32(u32::from_le_bytes(
                take(buf, &mut pos, 4)?.try_into().unwrap(),
            )),
            _ => return Err(Malformed),
        };
        out.push((num, v));
    }
    Ok(out)
}

/// The first value of field `num`, the last-wins rule aside: USP never
/// repeats a singular field.
pub fn get<'a>(f: &[(u32, Value<'a>)], num: u32) -> Option<Value<'a>> {
    f.iter().find(|(n, _)| *n == num).map(|(_, v)| *v)
}

/// Every value of repeated field `num`.
pub fn all<'a>(f: &'a [(u32, Value<'a>)], num: u32) -> impl Iterator<Item = Value<'a>> + 'a {
    f.iter().filter(move |(n, _)| *n == num).map(|(_, v)| *v)
}

/// The entries of a `map<string, string>` field.
pub fn map<'a>(f: &[(u32, Value<'a>)], num: u32) -> Vec<(&'a str, &'a str)> {
    f.iter()
        .filter(|(n, _)| *n == num)
        .filter_map(|(_, v)| {
            let e = fields(v.bytes()).ok()?;
            Some((
                get(&e, 1).map(Value::str).unwrap_or(""),
                get(&e, 2).map(Value::str).unwrap_or(""),
            ))
        })
        .collect()
}

#[derive(Default)]
pub struct Writer {
    pub buf: Vec<u8>,
}

impl Writer {
    fn varint(&mut self, mut v: u64) {
        while v >= 0x80 {
            self.buf.push((v as u8) | 0x80);
            v >>= 7;
        }
        self.buf.push(v as u8);
    }

    fn key(&mut self, num: u32, wire: u64) {
        self.varint((u64::from(num) << 3) | wire);
    }

    /// Proto3 leaves default values off the wire.
    pub fn uint(&mut self, num: u32, v: u64) -> &mut Self {
        if v != 0 {
            self.key(num, 0);
            self.varint(v);
        }
        self
    }

    pub fn bool(&mut self, num: u32, v: bool) -> &mut Self {
        self.uint(num, v.into())
    }

    pub fn fixed32(&mut self, num: u32, v: u32) -> &mut Self {
        if v != 0 {
            self.key(num, 5);
            self.buf.extend_from_slice(&v.to_le_bytes());
        }
        self
    }

    pub fn bytes(&mut self, num: u32, v: &[u8]) -> &mut Self {
        if !v.is_empty() {
            self.key(num, 2);
            self.varint(v.len() as u64);
            self.buf.extend_from_slice(v);
        }
        self
    }

    pub fn str(&mut self, num: u32, v: &str) -> &mut Self {
        self.bytes(num, v.as_bytes())
    }

    /// One element of a repeated string, written even when empty, since
    /// its position carries meaning.
    pub fn str_item(&mut self, num: u32, v: &str) -> &mut Self {
        self.key(num, 2);
        self.varint(v.len() as u64);
        self.buf.extend_from_slice(v.as_bytes());
        self
    }

    /// A sub-message, written even when empty: an empty message in a
    /// oneof still selects its case.
    pub fn msg(&mut self, num: u32, build: impl FnOnce(&mut Writer)) -> &mut Self {
        let mut w = Writer::default();
        build(&mut w);
        self.key(num, 2);
        self.varint(w.buf.len() as u64);
        self.buf.extend_from_slice(&w.buf);
        self
    }

    /// One `map<string, string>` entry.
    pub fn entry(&mut self, num: u32, k: &str, v: &str) -> &mut Self {
        self.msg(num, |e| {
            e.str(1, k).str(2, v);
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_every_wire_type() {
        let mut w = Writer::default();
        w.uint(1, 300)
            .bool(2, true)
            .fixed32(3, 7004)
            .str(4, "Device.")
            .msg(5, |m| {
                m.str(1, "inner");
            })
            .entry(6, "Alias", "bng")
            .entry(6, "Host", "")
            .str_item(7, "")
            .uint(8, 0);
        let f = fields(&w.buf).unwrap();
        assert_eq!(get(&f, 1).unwrap().uint(), 300);
        assert_eq!(get(&f, 2).unwrap().uint(), 1);
        assert_eq!(get(&f, 3), Some(Value::Fixed32(7004)));
        assert_eq!(get(&f, 4).unwrap().str(), "Device.");
        let inner = fields(get(&f, 5).unwrap().bytes()).unwrap();
        assert_eq!(get(&inner, 1).unwrap().str(), "inner");
        assert_eq!(map(&f, 6), vec![("Alias", "bng"), ("Host", "")]);
        assert_eq!(all(&f, 7).count(), 1);
        assert!(get(&f, 8).is_none(), "defaults stay off the wire");
    }

    #[test]
    fn rejects_truncation_and_bad_wire_types() {
        let mut w = Writer::default();
        w.str(1, "hello");
        let b = &w.buf[..w.buf.len() - 1];
        assert_eq!(fields(b), Err(Malformed));
        assert_eq!(fields(&[0x0b]), Err(Malformed)); // wire type 3, groups
        assert_eq!(fields(&[0x08, 0xff]), Err(Malformed));
        assert_eq!(
            fields(&[0x12, 0xff, 0xff, 0xff, 0xff, 0x0f]),
            Err(Malformed)
        );
    }

    #[test]
    fn matches_protoc_bytes() {
        // Header { msg_id: "1", msg_type: GET (1) }, as protoc encodes it.
        let mut w = Writer::default();
        w.str(1, "1").uint(2, 1);
        assert_eq!(w.buf, [0x0a, 0x01, b'1', 0x10, 0x01]);
    }
}
