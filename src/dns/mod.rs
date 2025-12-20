pub mod answer;
pub mod header;
pub mod question;

use std::net::Ipv4Addr;

use header::HEADER_BYTES;
use question::parse_dns_question;
use answer::DnsAnswer;

pub fn handle_request(buf: &[u8]) -> Vec<u8> {
    let mut header = header::parse_dns_header(&buf[..HEADER_BYTES]);
    header.qr = 1;
    header.ancount = 1;

    let (question, _) = parse_dns_question(buf, HEADER_BYTES);

    let answer = DnsAnswer { name: question.get_qname().to_string() , ttl: 60, ip: Ipv4Addr::new(8,8,8,8) };

    let mut response = Vec::new();
    response.extend_from_slice(&header.to_bytes());
    response.extend_from_slice(&question.to_bytes());
    response.extend_from_slice(&answer.to_bytes());

    response
}
