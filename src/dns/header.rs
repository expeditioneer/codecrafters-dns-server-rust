pub const HEADER_BYTES: usize = 12;

#[derive(Debug)]
pub struct DnsHeader {
    pub id: u16,      // Packet Identifier (16 bits)
    pub qr: u8,       // 1 bit
    pub opcode: u8,   // 4 bits
    pub aa: u8,       // 1 bit
    pub tc: u8,       // 1 bit
    pub rd: u8,       // 1 bit
    pub ra: u8,       // 1 bit
    pub z: u8,        // 3 bits
    pub rcode: u8,    // 4 bits
    pub qdcount: u16, // 16 bits
    pub ancount: u16, // 16 bits
    pub nscount: u16, // 16 bits
    pub arcount: u16, // 16 bits
}

impl DnsHeader {
    pub fn to_bytes(&self) -> [u8; 12] {
        let mut buf = [0u8; 12];
        buf[0..2].copy_from_slice(&self.id.to_be_bytes());

        let flags1 =
            (self.qr << 7) | (self.opcode << 3) | (self.aa << 2) | (self.tc << 1) | self.rd;

        let flags2 = (self.ra << 7) | (self.z << 4) | self.rcode;

        buf[2] = flags1;
        buf[3] = flags2;

        // Counts
        buf[4..6].copy_from_slice(&self.qdcount.to_be_bytes());
        buf[6..8].copy_from_slice(&self.ancount.to_be_bytes());
        buf[8..10].copy_from_slice(&self.nscount.to_be_bytes());
        buf[10..12].copy_from_slice(&self.arcount.to_be_bytes());

        buf
    }
}

pub fn parse_dns_header(buf: &[u8]) -> DnsHeader {
    // Ensure buf has at least 12 bytes
    assert!(buf.len() >= HEADER_BYTES, "Buffer too short for DNS header");

    let id = u16::from_be_bytes([buf[0], buf[1]]);

    // Second byte: QR (1), OPCODE (4), AA (1), TC (1), RD (1)
    let flags1 = buf[2];
    let flags2 = buf[3];

    let qr = (flags1 & 0b1000_0000) >> 7;
    let opcode = (flags1 & 0b0111_1000) >> 3;
    let aa = (flags1 & 0b0000_0100) >> 2;
    let tc = (flags1 & 0b0000_0010) >> 1;
    let rd = flags1 & 0b0000_0001;

    let ra = (flags2 & 0b1000_0000) >> 7;
    let z = (flags2 & 0b0111_0000) >> 4;
    
    let rcode: u8 = if opcode == 0 { 0 } else { 4 };

    let qdcount = u16::from_be_bytes([buf[4], buf[5]]);
    let ancount = u16::from_be_bytes([buf[6], buf[7]]);
    let nscount = u16::from_be_bytes([buf[8], buf[9]]);
    let arcount = u16::from_be_bytes([buf[10], buf[11]]);

    DnsHeader {
        id,
        qr,
        opcode,
        aa,
        tc,
        rd,
        ra,
        z,
        rcode,
        qdcount,
        ancount,
        nscount,
        arcount,
    }
}
