pub mod answer;
pub mod header;
pub mod question;

use anyhow::{Context, Result};
use std::net::{Ipv4Addr, UdpSocket};

use answer::DnsAnswer;
use header::{DnsHeader, HEADER_BYTES};
use question::{parse_dns_question, parse_qname};

pub fn handle_request(buf: &[u8], resolver_socket: &UdpSocket) -> Vec<u8> {
    match handle_request_inner(buf, resolver_socket) {
        Ok(response) => response,
        Err(err) => {
            eprintln!("DNS error: {err:#}");
            match header::parse_dns_header(buf.get(..HEADER_BYTES).unwrap_or_default()) {
                Ok(header) => make_error_response(header, 2), // SERVFAIL
                Err(_) => Vec::new(),
            }
        }
    }
}

fn handle_request_inner(buf: &[u8], resolver_socket: &UdpSocket) -> Result<Vec<u8>> {
    let header = header::parse_dns_header(buf.get(..HEADER_BYTES).context("request too short")?)
        .context("failed to parse DNS header")?;

    let (questions, _next_offset) = parse_questions(buf, &header)?;

    let mut response_header = header;
    response_header.qr = 1;
    response_header.ancount = 0;
    response_header.nscount = 0;
    response_header.arcount = 0;
    response_header.rcode = 0;

    if response_header.opcode != 0 {
        response_header.rcode = 4; // Not Implemented
        return Ok(encode_response(response_header, &questions, &[]));
    }

    let mut all_answers = Vec::new();
    let mut upstream_header: Option<DnsHeader> = None;

    for question in &questions {
        let (resp_header, answers) = forward_single_question(&header, question, resolver_socket)?;
        upstream_header.get_or_insert(resp_header);
        all_answers.extend(answers);
    }

    if let Some(upstream_header) = upstream_header {
        response_header.ra = upstream_header.ra;
        response_header.rcode = upstream_header.rcode;
    }

    response_header.qdcount = questions.len() as u16;
    response_header.ancount = all_answers.len() as u16;

    Ok(encode_response(response_header, &questions, &all_answers))
}

fn parse_questions(buf: &[u8], header: &DnsHeader) -> Result<(Vec<question::DnsQuestion>, usize)> {
    let mut offset = HEADER_BYTES;
    let mut questions = Vec::with_capacity(header.qdcount as usize);

    for _ in 0..header.qdcount {
        let (question, next_offset) = parse_dns_question(buf, offset)
            .map_err(|err| anyhow::anyhow!(err))
            .context("failed to parse question")?;
        offset = next_offset;
        questions.push(question);
    }

    Ok((questions, offset))
}

fn forward_single_question(
    request_header: &DnsHeader,
    question: &question::DnsQuestion,
    resolver_socket: &UdpSocket,
) -> Result<(DnsHeader, Vec<DnsAnswer>)> {
    let mut query_header = *request_header;
    query_header.qr = 0;
    query_header.aa = 0;
    query_header.tc = 0;
    query_header.ra = 0;
    query_header.z = 0;
    query_header.rcode = 0;
    query_header.qdcount = 1;
    query_header.ancount = 0;
    query_header.nscount = 0;
    query_header.arcount = 0;

    let mut query = Vec::new();
    query.extend_from_slice(&query_header.to_bytes());
    query.extend_from_slice(&question.to_bytes());

    resolver_socket
        .send(&query)
        .context("failed to send query to resolver")?;

    let mut resp_buf = [0u8; 4096];
    let size = resolver_socket
        .recv(&mut resp_buf)
        .context("failed to receive response from resolver")?;
    let resp = &resp_buf[..size];

    let response_header =
        header::parse_dns_header(resp.get(..HEADER_BYTES).context("response too short")?)
            .context("failed to parse resolver DNS header")?;

    let mut offset = HEADER_BYTES;
    for _ in 0..response_header.qdcount {
        let (_question, next_offset) = parse_dns_question(resp, offset)
            .map_err(|err| anyhow::anyhow!(err))
            .context("failed to parse resolver question")?;
        offset = next_offset;
    }

    let answers = parse_answers(resp, offset, response_header.ancount)?;
    Ok((response_header, answers))
}

fn parse_answers(buf: &[u8], mut offset: usize, ancount: u16) -> Result<Vec<DnsAnswer>> {
    let mut answers = Vec::with_capacity(ancount as usize);

    for _ in 0..ancount {
        let (name, next_offset) = parse_qname(buf, offset)
            .map_err(|err| anyhow::anyhow!(err))
            .context("failed to parse answer NAME")?;
        offset = next_offset;

        if offset + 10 > buf.len() {
            anyhow::bail!("answer RR truncated");
        }

        let rr_type = u16::from_be_bytes([buf[offset], buf[offset + 1]]);
        let rr_class = u16::from_be_bytes([buf[offset + 2], buf[offset + 3]]);
        let ttl = u32::from_be_bytes([
            buf[offset + 4],
            buf[offset + 5],
            buf[offset + 6],
            buf[offset + 7],
        ]);
        let rdlength = u16::from_be_bytes([buf[offset + 8], buf[offset + 9]]) as usize;
        offset += 10;

        if offset + rdlength > buf.len() {
            anyhow::bail!("answer RDATA truncated");
        }

        if rr_type == 1 && rr_class == 1 && rdlength == 4 {
            let ip = Ipv4Addr::new(
                buf[offset],
                buf[offset + 1],
                buf[offset + 2],
                buf[offset + 3],
            );
            answers.push(DnsAnswer { name, ttl, ip });
        }

        offset += rdlength;
    }

    Ok(answers)
}

fn encode_response(
    header: DnsHeader,
    questions: &[question::DnsQuestion],
    answers: &[DnsAnswer],
) -> Vec<u8> {
    let mut response = Vec::new();
    response.extend_from_slice(&header.to_bytes());
    for question in questions {
        response.extend_from_slice(&question.to_bytes());
    }
    for answer in answers {
        response.extend_from_slice(&answer.to_bytes());
    }
    response
}

fn make_error_response(mut header: DnsHeader, rcode: u8) -> Vec<u8> {
    header.qr = 1;
    header.rcode = rcode;
    header.ancount = 0;
    header.nscount = 0;
    header.arcount = 0;
    header.to_bytes().to_vec()
}
