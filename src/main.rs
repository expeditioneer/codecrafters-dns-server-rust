use anyhow::{Context, Result, anyhow};
use std::{net::UdpSocket, time::Duration};

mod dns;

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().collect();

    let resolver_addr = if args.len() >= 3 && args[1] == "--resolver" {
        args[2].clone()
    } else {
        return Err(anyhow!("Usage: ./your_server --resolver <ip:port>"));
    };

    let resolver_socket = UdpSocket::bind("0.0.0.0:0").context("failed to bind resolver socket")?;
    resolver_socket
        .connect(&resolver_addr)
        .with_context(|| format!("failed to connect to resolver {resolver_addr}"))?;
    resolver_socket
        .set_read_timeout(Some(Duration::from_secs(2)))
        .context("failed to set resolver read timeout")?;

    let udp_socket = UdpSocket::bind("127.0.0.1:2053").context("failed to bind udp socket")?;
    let mut buf = [0u8; 512];

    loop {
        let (size, source) = udp_socket
            .recv_from(&mut buf)
            .context("failed to receive data")?;
        let response = dns::handle_request(&buf[..size], &resolver_socket);
        udp_socket
            .send_to(&response, source)
            .context("failed to send response")?;
    }
}
