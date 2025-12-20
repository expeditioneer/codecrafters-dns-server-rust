
#[derive(Debug)]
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

fn parse_qname(buf: &[u8], mut offset: usize) -> (String, usize) {
    let mut labels = Vec::new();

    loop {
        let len = buf[offset] as usize;
        offset += 1;

        if len == 0 {
            break;
        }

        let label = &buf[offset..offset + len];
        labels.push(String::from_utf8_lossy(label).to_string());
        offset += len;
    }

    (labels.join("."), offset)
}

pub fn parse_dns_question(buf: &[u8], offset: usize) -> (DnsQuestion, usize) {
    let (qname, mut offset) = parse_qname(buf, offset);

    let qtype = u16::from_be_bytes([buf[offset], buf[offset + 1]]);
    offset += 2;

    let qclass = u16::from_be_bytes([buf[offset], buf[offset + 1]]);
    offset += 2;

    (
        DnsQuestion {
            qname,
            qtype,
            qclass,
        },
        offset,
    )
}
