//! Read-only DNS checks before invoking the ACME backend.
use anyhow::{Context, Result, ensure};
use std::{
    fs::File,
    io::{Read, Write},
    net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs, UdpSocket},
    time::Duration,
};

pub(crate) const RECURSORS: &str = "1.1.1.1:53,8.8.8.8:53";
const TIMEOUT: Duration = Duration::from_secs(2);

enum Transport {
    Udp,
    Tcp,
}

fn question(host: &str, recursive: bool) -> Result<Vec<u8>> {
    let mut id = [0u8; 2];
    File::open("/dev/urandom")?.read_exact(&mut id)?;
    let mut request = vec![id[0], id[1], u8::from(recursive), 0, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in host.trim_end_matches('.').split('.') {
        ensure!(
            (1..=63).contains(&label.len()) && label.is_ascii(),
            "invalid DNS query name"
        );
        request.push(label.len() as u8);
        request.extend_from_slice(label.as_bytes());
    }
    request.extend_from_slice(&[0, 0, 16, 0, 1]);
    ensure!(
        request.len() <= 271,
        "DNS query name exceeds the wire limit"
    );
    Ok(request)
}

fn query(address: SocketAddr, name: &str, recursive: bool, transport: Transport) -> Result<u16> {
    let request = question(name, recursive)?;
    let answer = match transport {
        Transport::Udp => {
            let wildcard = if address.is_ipv4() {
                "0.0.0.0:0"
            } else {
                "[::]:0"
            };
            let socket = UdpSocket::bind(wildcard)?;
            socket.set_read_timeout(Some(TIMEOUT))?;
            socket.set_write_timeout(Some(TIMEOUT))?;
            socket.connect(address)?;
            socket.send(&request)?;
            let mut answer = vec![0; 4096];
            let count = socket.recv(&mut answer)?;
            answer.truncate(count);
            answer
        }
        Transport::Tcp => {
            let mut stream = TcpStream::connect_timeout(&address, TIMEOUT)?;
            stream.set_read_timeout(Some(TIMEOUT))?;
            stream.set_write_timeout(Some(TIMEOUT))?;
            let length = u16::try_from(request.len())?;
            stream.write_all(&length.to_be_bytes())?;
            stream.write_all(&request)?;
            let mut length = [0; 2];
            stream.read_exact(&mut length)?;
            let mut answer = vec![0; usize::from(u16::from_be_bytes(length))];
            stream.read_exact(&mut answer)?;
            answer
        }
    };
    ensure!(
        answer.len() >= request.len()
            && answer[..2] == request[..2]
            && answer[2] & 0xfa == 0x80
            && matches!(answer[3] & 0x0f, 0 | 3)
            && answer[4..6] == [0, 1]
            && answer[12..request.len()].eq_ignore_ascii_case(&request[12..]),
        "invalid or truncated DNS response"
    );
    ensure!(
        recursive || answer[2] & 4 != 0,
        "configured DNS server is not authoritative for the challenge name"
    );
    Ok(u16::from_be_bytes([answer[6], answer[7]]))
}

fn probe(address: SocketAddr, name: &str, recursive: bool, tcp: bool) -> Result<(u16, bool)> {
    if !tcp && let Ok(answers) = query(address, name, recursive, Transport::Udp) {
        return Ok((answers, false));
    }
    let answers = query(address, name, recursive, Transport::Tcp).context(
        "DNS query failed over TCP; verify resolver/authority reachability before continuing",
    )?;
    Ok((answers, true))
}

pub(crate) fn server(value: &str) -> Result<SocketAddr> {
    let value = value.trim().trim_end_matches('.');
    if let Ok(ip) = value.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, 53));
    }
    if let Ok(address) = value.parse::<SocketAddr>() {
        ensure!(address.port() != 0, "DNS port must be nonzero");
        return Ok(address);
    }
    let endpoint = if value.contains(':') {
        value.to_owned()
    } else {
        format!("{value}:53")
    };
    endpoint
        .to_socket_addrs()?
        .next()
        .context("DNS server did not resolve")
}

pub async fn preflight(host: &str, authorities: Vec<String>, forced: bool) -> Result<bool> {
    let name = format!("_acme-challenge.{}", host.trim_end_matches('.'));
    tokio::task::spawn_blocking(move || {
        let mut tcp = forced;
        for resolver in RECURSORS.split(',') {
            let (_, used_tcp) = probe(server(resolver)?, &name, true, forced)?;
            tcp |= used_tcp;
        }
        for nameserver in authorities {
            let (_, used_tcp) = probe(server(&nameserver)?, &name, false, forced)?;
            tcp |= used_tcp;
        }
        Ok(tcp)
    })
    .await?
}
