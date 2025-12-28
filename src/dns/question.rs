const POINTER_BITMASK: u8 = 0b1100_0000;

#[derive(Clone, Debug)]
pub struct DnsQuestion {
    qname: String,
    qtype: u16,
    qclass: u16,
}

impl DnsQuestion {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::new();

        for label in self.qname.split('.') {
            buf.push(label.len() as u8);
            buf.extend_from_slice(label.as_bytes());
        }
        buf.push(0); // end of QNAME

        // QTYPE
        buf.extend_from_slice(&self.qtype.to_be_bytes());

        // QCLASS
        buf.extend_from_slice(&self.qclass.to_be_bytes());

        buf
    }

    pub fn get_qname(&self) -> &str {
        &self.qname
    }
}

pub(crate) fn parse_qname(buf: &[u8], mut offset: usize) -> Result<(String, usize), &'static str> {
    let mut labels = Vec::new();
    let mut jumped = false;
    let mut original_offset = offset;
    let mut seen_offsets = Vec::new();

    loop {
        if offset >= buf.len() {
            return Err("Offset out of bounds");
        }

        // Loop detection
        if seen_offsets.contains(&offset) {
            return Err("Compression pointer loop detected");
        }
        seen_offsets.push(offset);

        let len = buf[offset];

        // Pointer: 11xxxxxx xxxxxxxx
        if len & POINTER_BITMASK == POINTER_BITMASK {
            if offset + 1 >= buf.len() {
                return Err("Incomplete compression pointer");
            }

            let b2 = buf[offset + 1];
            let pointer = (((len & !POINTER_BITMASK) as usize) << 8) | b2 as usize;

            if !jumped {
                original_offset = offset + 2;
            }

            offset = pointer;
            jumped = true;
            continue;
        }

        // End of name
        if len == 0 {
            offset += 1;
            break;
        }

        // Normal label
        offset += 1;
        if offset + len as usize > buf.len() {
            return Err("Label length out of bounds");
        }

        let label = &buf[offset..offset + len as usize];
        labels.push(String::from_utf8_lossy(label).to_string());
        offset += len as usize;
    }

    Ok((
        labels.join("."),
        if jumped { original_offset } else { offset },
    ))
}

pub fn parse_dns_question(buf: &[u8], offset: usize) -> Result<(DnsQuestion, usize), &'static str> {
    let (qname, offset) = parse_qname(buf, offset)?;

    if offset + 4 > buf.len() {
        return Err("Question section truncated");
    }

    let qtype = u16::from_be_bytes([buf[offset], buf[offset + 1]]);
    let qclass = u16::from_be_bytes([buf[offset + 2], buf[offset + 3]]);

    Ok((
        DnsQuestion {
            qname,
            qtype,
            qclass,
        },
        offset + 4,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dns_question_to_bytes_basic() {
        let q = DnsQuestion {
            qname: "www.example.com".to_string(),
            qtype: 1,  // A
            qclass: 1, // IN
        };

        let bytes = q.to_bytes();

        let expected = vec![
            3, b'w', b'w', b'w', 7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm',
            0, 0, 1, // QTYPE
            0, 1, // QCLASS
        ];

        assert_eq!(bytes, expected);
    }

    #[test]
    fn parse_qname_simple() {
        let buf = vec![
            3, b'w', b'w', b'w', 7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm',
            0,
        ];

        let (name, offset) = parse_qname(&buf, 0).unwrap();

        assert_eq!(name, "www.example.com");
        assert_eq!(offset, buf.len());
    }

    #[test]
    fn dns_question_round_trip() {
        let q = DnsQuestion {
            qname: "example.com".to_string(),
            qtype: 15, // MX
            qclass: 1,
        };

        let bytes = q.to_bytes();

        let (parsed, offset) = parse_dns_question(&bytes, 0).unwrap();

        assert_eq!(parsed.qname, q.qname);
        assert_eq!(parsed.qtype, q.qtype);
        assert_eq!(parsed.qclass, q.qclass);
        assert_eq!(offset, bytes.len());
    }

    #[test]
    fn parse_qname_with_pointer() {
        let buf = vec![
            3,
            b'w',
            b'w',
            b'w',
            7,
            b'e',
            b'x',
            b'a',
            b'm',
            b'p',
            b'l',
            b'e',
            3,
            b'c',
            b'o',
            b'm',
            0,
            3,
            b'f',
            b'o',
            b'o',
            0b1100_0000,
            0,
        ];

        let (name, _) = parse_qname(&buf, 17).unwrap();
        assert_eq!(name, "foo.www.example.com");
    }
}
