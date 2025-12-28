pub const HEADER_BYTES: usize = 12;

use thiserror::Error;

#[derive(Debug, PartialEq, Error)]
pub enum DnsHeaderError {
    #[error("buffer too short")]
    BufferTooShort,
    #[error("invalid Z bits: {0}")]
    InvalidZBits(u8),
}

#[derive(Clone, Copy, Debug)]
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
pub fn parse_dns_header(buf: &[u8]) -> Result<DnsHeader, DnsHeaderError> {
    if buf.len() < HEADER_BYTES {
        return Err(DnsHeaderError::BufferTooShort);
    }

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
    let rcode = flags2 & 0b1111;

    if z != 0 {
        return Err(DnsHeaderError::InvalidZBits(z));
    }

    let qdcount = u16::from_be_bytes([buf[4], buf[5]]);
    let ancount = u16::from_be_bytes([buf[6], buf[7]]);
    let nscount = u16::from_be_bytes([buf[8], buf[9]]);
    let arcount = u16::from_be_bytes([buf[10], buf[11]]);

    Ok(DnsHeader {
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
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_dns_header_to_bytes() {
        let header = DnsHeader {
            id: 0xABCD,
            qr: 1,
            opcode: 0,
            aa: 1,
            tc: 0,
            rd: 1,
            ra: 1,
            z: 0,
            rcode: 0,
            qdcount: 1,
            ancount: 2,
            nscount: 3,
            arcount: 4,
        };

        let bytes = header.to_bytes();

        assert_eq!(
            bytes,
            [
                0xAB,
                0xCD,        // ID
                0b1000_0101, // flags1: QR=1, AA=1, RD=1
                0b1000_0000, // flags2: RA=1
                0x00,
                0x01, // QDCOUNT
                0x00,
                0x02, // ANCOUNT
                0x00,
                0x03, // NSCOUNT
                0x00,
                0x04, // ARCOUNT
            ]
        );
    }

    #[test]
    fn test_parse_dns_header() {
        let buf = [
            0x12,
            0x34,        // ID
            0b0010_1011, // QR=0, OPCODE=5, AA=0, TC=0, RD=1
            0b1000_1111, // RA=1, Z=1, RCODE=15
            0x00,
            0x01, // QDCOUNT
            0x00,
            0x02, // ANCOUNT
            0x00,
            0x03, // NSCOUNT
            0x00,
            0x04, // ARCOUNT
        ];

        let header = parse_dns_header(&buf).unwrap();

        assert_eq!(header.id, 0x1234);
        assert_eq!(header.qr, 0);
        assert_eq!(header.opcode, 5);
        assert_eq!(header.rd, 1);
        assert_eq!(header.ra, 1);
        assert_eq!(header.z, 0);
        assert_eq!(header.qdcount, 1);
        assert_eq!(header.ancount, 2);
        assert_eq!(header.nscount, 3);
        assert_eq!(header.arcount, 4);
    }

    #[test]
    fn test_round_trip_dns_header() {
        let header = DnsHeader {
            id: 0xFFFF,
            qr: 1,
            opcode: 3,
            aa: 1,
            tc: 1,
            rd: 1,
            ra: 1,
            z: 0,
            rcode: 2,
            qdcount: 10,
            ancount: 20,
            nscount: 30,
            arcount: 40,
        };

        let bytes = header.to_bytes();
        let parsed = parse_dns_header(&bytes).unwrap();

        assert_eq!(parsed.id, header.id);
        assert_eq!(parsed.qr, header.qr);
        assert_eq!(parsed.opcode, header.opcode);
        assert_eq!(parsed.aa, header.aa);
        assert_eq!(parsed.tc, header.tc);
        assert_eq!(parsed.rd, header.rd);
        assert_eq!(parsed.ra, header.ra);
        assert_eq!(parsed.z, header.z);
        assert_eq!(parsed.qdcount, header.qdcount);
        assert_eq!(parsed.ancount, header.ancount);
        assert_eq!(parsed.nscount, header.nscount);
        assert_eq!(parsed.arcount, header.arcount);
    }

    #[test]
    fn test_parse_dns_header_short_buffer() {
        let buf = [0u8; 5];
        let result = parse_dns_header(&buf);

        assert!(result.is_err());
    }
}
