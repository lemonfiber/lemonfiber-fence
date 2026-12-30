//! Asking a host outside the stack whether it takes a secret, from where its service stands.
//!
//! lemonfiber runs `fence present <standing>` once, in a throwaway container on the network of
//! the service the secret is for, and hands the request over standard input, so the secret is
//! in no argument, in no environment and in nothing the engine says of the container. It asks
//! one host over TLS, connects only to a public address of it, or through the egress it is
//! handed, follows no redirect, and prints the status alone. What the host said beside it is
//! never printed.

use std::fmt::Display;
use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs as _};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use lemonfiber_outward::{internal, literal};
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};

/// How long the whole request may take, from finding the host to its answer.
pub const TRIED_WITHIN: Duration = Duration::from_secs(20);

/// The most of an answer that is read.
const ANSWER_MOST: usize = 16 * 1024;

/// How long one address is given to take a connection.
const CONNECTS_WITHIN: Duration = Duration::from_secs(5);

/// Where the image keeps the authorities a host's certificate is held to.
pub const ROOTS: &str = "/etc/ssl/certs/ca-certificates.crt";

/// What an address asked starts with.
const SECURE: &str = "https://";

/// The port it is asked at where it names none.
const SECURE_PORT: u16 = 443;

/// The headers the request writes itself.
const OURS: [&str; 5] = [
    "host",
    "connection",
    "content-length",
    "content-type",
    "transfer-encoding",
];

/// What the network the request leaves from is held to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Standing {
    /// What holds it already does, or nothing has to.
    Open,
    /// The guard whose network it is, which is waited for.
    Guarded,
    /// The rules of a fence, which the request puts in place itself before it asks.
    Refusing,
}

/// The standing `given` names.
///
/// # Errors
///
/// Where it names none, or anything beside it.
pub fn standing(given: &[String]) -> Result<Standing, String> {
    match given {
        [one] if one == "open" => Ok(Standing::Open),
        [one] if one == "guarded" => Ok(Standing::Guarded),
        [one] if one == "refusing" => Ok(Standing::Refusing),
        _ => Err("`open`, `guarded` or `refusing` is named, and nothing else".to_owned()),
    }
}

/// One request, holding a secret: it has no way to be printed.
#[derive(Clone, PartialEq, Eq)]
pub struct Asked {
    /// The host.
    host: String,
    /// The port it answers at.
    port: u16,
    /// The path asked.
    path: String,
    /// The egress it is asked through, where its service has one.
    through: Option<(String, u16)>,
    /// Each header's name and value.
    headers: Vec<(String, String)>,
    /// The JSON it is sent, where it is sent any.
    body: Option<String>,
}

/// The request `handed` holds, each part under its name.
///
/// # Errors
///
/// Which part is not one a request can hold, saying nothing of its value.
pub fn asked(handed: Vec<(String, String)>) -> Result<Asked, String> {
    let mut at = None;
    let mut through = None;
    let mut headers = Vec::new();
    let mut body = None;
    for (name, value) in handed {
        match name.as_str() {
            "URL" => at = Some(address(&value)?),
            "THROUGH" => through = Some(egress(&value)?),
            "HEADER" => headers.push(header(&value)?),
            "JSON" => body = Some(value),
            _ => return Err("a part of the request has a name none has".to_owned()),
        }
    }
    let (host, port, path) = at.ok_or("the request names no address")?;
    Ok(Asked {
        host,
        port,
        path,
        through,
        headers,
        body,
    })
}

/// The host, the port and the path of the address `url`.
fn address(url: &str) -> Result<(String, u16, String), String> {
    let wrong = || "the address is not https at a public name with a plain path".to_owned();
    let rest = url.strip_prefix(SECURE).ok_or_else(wrong)?;
    let (authority, path) = rest
        .find('/')
        .map_or((rest, "/"), |slash| rest.split_at(slash));
    let (host, port) = match authority.split_once(':') {
        Some((host, port)) => (host, port.parse().map_err(|_| wrong())?),
        None => (authority, SECURE_PORT),
    };
    let named = host
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || b".-".contains(&byte));
    let plain = path
        .bytes()
        .all(|byte| byte.is_ascii_graphic() && !b"?#".contains(&byte));
    if !named || !plain || port == 0 || !host.contains('.') || literal(host).is_some() {
        return Err(wrong());
    }
    Ok((host.to_owned(), port, path.to_owned()))
}

/// The host and the port of the egress `said` names.
fn egress(said: &str) -> Result<(String, u16), String> {
    said.strip_prefix("http://")
        .and_then(|rest| rest.split_once(':'))
        .and_then(|(host, port)| Some((host.to_owned(), port.parse().ok()?)))
        .filter(|(host, port)| !host.is_empty() && *port != 0)
        .ok_or_else(|| "the egress is not http at a host and a port".to_owned())
}

/// The name and the value of the header `line`.
fn header(line: &str) -> Result<(String, String), String> {
    line.split_once(": ")
        .filter(|(name, value)| {
            let ours = OURS.iter().any(|one| name.eq_ignore_ascii_case(one));
            !ours
                && !name.is_empty()
                && name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
                && !value.chars().any(char::is_control)
        })
        .map(|(name, value)| (name.to_owned(), value.to_owned()))
        .ok_or_else(|| "a header is not a name and a value a request can hold".to_owned())
}

/// The status the host of `asked` answers, its certificate held to the authorities `roots`
/// lists.
///
/// # Errors
///
/// Why it answered none, naming the host and nothing the request held.
pub fn answered(asked: &Asked, roots: &Path) -> Result<u16, String> {
    let host = &asked.host;
    let settings = trusting(roots)?;
    let stream = match &asked.through {
        Some(egress) => tunnelled(asked, egress)?,
        None => straight(host, &outside(host, asked.port)?)?,
    };
    let name = or_why(ServerName::try_from(host.clone()), host, "is no name")?;
    let session = ClientConnection::new(Arc::new(settings), name);
    let session = or_why(session, host, "cannot be asked over TLS")?;
    let mut stream = StreamOwned::new(session, stream);
    let taken = stream.write_all(&asked.written());
    or_why(taken, host, "did not take the request")?;
    or_why(stream.flush(), host, "did not take the request")?;
    or_why(status(&mut stream), host, "did not answer the request")
}

/// What `came`, or that `who` is or does `what`, and why.
fn or_why<T, W: Display>(came: Result<T, W>, who: &str, what: &str) -> Result<T, String> {
    came.map_err(|why| format!("{who} {what}: {why}"))
}

/// What holds a host's certificate to the authorities `roots` lists.
fn trusting(roots: &Path) -> Result<ClientConfig, String> {
    let who = format!("the authorities at {}", roots.display());
    let mut held = RootCertStore::empty();
    let listed = or_why(CertificateDer::pem_file_iter(roots), &who, "cannot be read")?;
    held.add_parsable_certificates(listed.flatten());
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let settings =
        ClientConfig::builder_with_provider(provider).with_safe_default_protocol_versions();
    Ok(or_why(settings, &who, "cannot be asked over TLS with")?
        .with_root_certificates(held)
        .with_no_client_auth())
}

/// Every address `host` stands for, each a public one.
fn outside(host: &str, port: u16) -> Result<Vec<SocketAddr>, String> {
    let found = or_why((host, port).to_socket_addrs(), host, "cannot be found")?;
    public(host, found.collect())
}

/// `found`, the addresses of `host`, where every one of them is public.
fn public(host: &str, found: Vec<SocketAddr>) -> Result<Vec<SocketAddr>, String> {
    let inside = |at: &SocketAddr| internal(at.ip());
    if found.is_empty() || found.iter().any(inside) {
        return Err(format!("{host} is not at a public address alone"));
    }
    Ok(found)
}

/// A connection to the first of `addresses` that takes one.
fn connected(addresses: &[SocketAddr]) -> std::io::Result<TcpStream> {
    let mut last = std::io::Error::from(ErrorKind::AddrNotAvailable);
    for at in addresses {
        match TcpStream::connect_timeout(at, CONNECTS_WITHIN) {
            Ok(stream) => return Ok(stream),
            Err(why) => last = why,
        }
    }
    Err(last)
}

/// A connection to `host`, at the first of its `addresses` that takes one.
fn straight(host: &str, addresses: &[SocketAddr]) -> Result<TcpStream, String> {
    or_why(connected(addresses), host, "does not answer")
}

/// A connection to the host of `asked` through the egress at `host` and `port`.
fn tunnelled(asked: &Asked, (host, port): &(String, u16)) -> Result<TcpStream, String> {
    let carried = || -> std::io::Result<(TcpStream, u16)> {
        let addresses: Vec<SocketAddr> = (host.as_str(), *port).to_socket_addrs()?.collect();
        let mut stream = connected(&addresses)?;
        let to = format!("{}:{}", asked.host, asked.port);
        stream.write_all(format!("CONNECT {to} HTTP/1.1\r\nHost: {to}\r\n\r\n").as_bytes())?;
        let head = head(&mut stream)?;
        Ok((stream, coded(&head)?))
    };
    match carried() {
        Ok((stream, 200)) => Ok(stream),
        Ok((_, status)) => Err(format!("{host} answered {status} and carries it nowhere")),
        Err(why) => Err(format!("{host} does not carry it: {why}")),
    }
}

/// The status line and headers `stream` answers with, read to where they end and no further.
fn head(stream: &mut dyn Read) -> std::io::Result<Vec<u8>> {
    let mut head = Vec::new();
    let mut byte = [0_u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        if head.len() == ANSWER_MOST {
            return Err(std::io::Error::from(ErrorKind::InvalidData));
        }
        stream.read_exact(&mut byte)?;
        head.extend_from_slice(&byte);
    }
    Ok(head)
}

/// The status `stream` answers with, of at most [`ANSWER_MOST`] bytes of it.
fn status(stream: &mut dyn Read) -> std::io::Result<u16> {
    coded(&head(stream)?)
}

/// The status the answer `head` opens with.
fn coded(head: &[u8]) -> std::io::Result<u16> {
    std::str::from_utf8(head)
        .ok()
        .filter(|head| head.starts_with("HTTP/"))
        .and_then(|head| head.split_whitespace().nth(1))
        .and_then(|code| code.parse().ok())
        .ok_or_else(|| std::io::Error::from(ErrorKind::InvalidData))
}

impl Asked {
    /// It, as the host is sent it.
    fn written(&self) -> Vec<u8> {
        let method = if self.body.is_some() { "POST" } else { "GET" };
        let host = if self.port == SECURE_PORT {
            self.host.clone()
        } else {
            format!("{}:{}", self.host, self.port)
        };
        let mut written = format!(
            "{method} {} HTTP/1.1\r\nHost: {host}\r\nAccept: */*\r\nConnection: close\r\n",
            self.path
        );
        for (name, value) in &self.headers {
            written.extend([name, ": ", value, "\r\n"]);
        }
        if let Some(body) = &self.body {
            let length = body.len().to_string();
            written.extend([
                "Content-Type: application/json\r\nContent-Length: ",
                &length,
                "\r\n",
            ]);
        }
        written.push_str("\r\n");
        written.push_str(self.body.as_deref().unwrap_or_default());
        written.into_bytes()
    }
}

/// What a request came to, as the one line lemonfiber reads.
#[must_use]
pub fn said(answered: &Result<u16, String>) -> String {
    match answered {
        Ok(status) => format!("answered {status}"),
        Err(why) => format!("silent: {why}"),
    }
}

#[cfg(test)]
mod tests;
