use std::net::Ipv4Addr;

#[derive(Debug)]
#[derive(Clone)]
pub struct DnsAnswer {
    pub name: String,
    pub ttl: u32,
    pub ip: Ipv4Addr,
}

impl DnsAnswer {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::new();

        // NAME (same format as QNAME)
        for label in self.name.split('.') {
            buf.push(label.len() as u8);
            buf.extend_from_slice(label.as_bytes());
        }
        buf.push(0);

        // TYPE = A (1)
        buf.extend_from_slice(&1u16.to_be_bytes());

        // CLASS = IN (1)
        buf.extend_from_slice(&1u16.to_be_bytes());

        // TTL
        buf.extend_from_slice(&self.ttl.to_be_bytes());

        // RDLENGTH = 4 (IPv4)
        buf.extend_from_slice(&4u16.to_be_bytes());

        // RDATA
        buf.extend_from_slice(&self.ip.octets());

        buf
    }
}
