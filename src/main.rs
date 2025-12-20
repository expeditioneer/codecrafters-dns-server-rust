#[allow(unused_imports)]
use std::net::UdpSocket;

const HEADER_BYTES: usize = 12;

#[derive(Debug)]
struct DnsHeader {
    id: u16,       // Packet Identifier (16 bits)
    qr: u8,        // 1 bit
    opcode: u8,    // 4 bits
    aa: u8,        // 1 bit
    tc: u8,        // 1 bit
    rd: u8,        // 1 bit
    ra: u8,        // 1 bit
    z: u8,         // 3 bits
    rcode: u8,     // 4 bits
    qdcount: u16,  // 16 bits
    ancount: u16,  // 16 bits
    nscount: u16,  // 16 bits
    arcount: u16,  // 16 bits
}

impl DnsHeader {
    fn to_bytes(&self) -> [u8; 12] {

        let mut buf = [0u8; 12];
        buf[0..2].copy_from_slice(&self.id.to_be_bytes());

        let flags1 = (self.qr << 7)
            | (self.opcode << 3)
            | (self.aa << 2)
            | (self.tc << 1)
            | self.rd;

        let flags2 = (self.ra << 7)
            | (self.z << 4)
            | self.rcode;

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

fn parse_dns_header(buf: &[u8]) -> DnsHeader {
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
    let z  = (flags2 & 0b0111_0000) >> 4;
    let rcode = flags2 & 0b0000_1111;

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

fn main() {
    println!("Logs from your program will appear here!");

    let udp_socket = UdpSocket::bind("127.0.0.1:2053").expect("Failed to bind to address");
    let mut buf = [0; 512];

    loop {
        match udp_socket.recv_from(&mut buf) {
            Ok((size, source)) => {
                println!("Received {} bytes from {}", size, source);

                let mut header = parse_dns_header(&buf[..HEADER_BYTES]);
                header.qr = 1;

                let response = header.to_bytes();
                
                udp_socket
                    .send_to(&response, source)
                    .expect("Failed to send response");
            }
            Err(e) => {
                eprintln!("Error receiving data: {}", e);
                break;
            }
        }
    }
}
