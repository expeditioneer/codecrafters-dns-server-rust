pub mod answer;
pub mod header;
pub mod question;

use std::net::Ipv4Addr;

use answer::DnsAnswer;
use header::HEADER_BYTES;
use question::parse_dns_question;

pub fn handle_request(buf: &[u8]) -> Vec<u8> {
    let header = match header::parse_dns_header(&buf[..HEADER_BYTES]) {
        Ok(h) => h,
        Err(_) => {
            // Cannot even parse header → nothing useful to send
            return Vec::new();
        }
    };

    let mut response_header = header;

    response_header.qr = 1;

    if response_header.opcode != 0 {
        response_header.rcode = 4; // Not Implemented
        response_header.ancount = 0;

        let mut response = Vec::new();
        response.extend_from_slice(&response_header.to_bytes());
        return response;
    }

    response_header.ancount = 0;

    let mut offset = HEADER_BYTES;
    let mut questions = Vec::new();
    let mut answers = Vec::new();

    for _ in 0..header.qdcount {
        match parse_dns_question(buf, offset) {
            Ok((question, next_offset)) => {
                offset = next_offset;
                let qname = question.get_qname().to_string();

                questions.push(question);

                answers.push(DnsAnswer {
                    name: qname,
                    ttl: 60,
                    ip: Ipv4Addr::new(8, 8, 8, 8),
                });
            }
            Err(_) => {
                // ❗ Parsing failed → FORMERR
                response_header.rcode = 1; // Format error
                response_header.ancount = 0;
                break;
            }
        }
    }

    if response_header.rcode == 0 {
        response_header.ancount = answers.len() as u16;
    }

    let mut response = Vec::new();
    response.extend_from_slice(&response_header.to_bytes());

    for q in questions {
        response.extend_from_slice(&q.to_bytes());
    }

    for a in answers {
        response.extend_from_slice(&a.to_bytes());
    }

    response
}
