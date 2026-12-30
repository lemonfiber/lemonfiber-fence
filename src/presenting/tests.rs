use std::io::{Cursor, Read as _, Write as _};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::Arc;
use std::thread::JoinHandle;

use rustls::{ServerConfig, ServerConnection, StreamOwned};

use super::{
    answered, asked, connected, head, outside, public, said, standing, status, straight, trusting,
    Asked, Standing, ANSWER_MOST,
};

/// The host asked.
const HOST: &str = "api.lemonfiber.app";

/// A secret no message may hold.
const SECRET: &str = "never-said-0123";

/// `parts`, as they are handed over.
fn parts(parts: &[(&str, &str)]) -> Vec<(String, String)> {
    parts
        .iter()
        .map(|&(name, value)| (name.to_owned(), value.to_owned()))
        .collect()
}

/// The request `handed` holds, or nothing where it holds none.
fn request(handed: &[(&str, &str)]) -> Option<Asked> {
    asked(parts(handed)).ok()
}

#[test]
fn a_standing_is_named_alone() {
    let named = |words: &[&str]| {
        let words: Vec<String> = words.iter().map(|&word| word.to_owned()).collect();
        standing(&words).ok()
    };
    assert_eq!(named(&["open"]), Some(Standing::Open));
    assert_eq!(named(&["guarded"]), Some(Standing::Guarded));
    assert_eq!(named(&["refusing"]), Some(Standing::Refusing));
    assert_eq!(named(&[]), None);
    assert_eq!(named(&["open", "open"]), None);
    assert_eq!(named(&["closed"]), None);
}

#[test]
fn a_request_is_written_whole_with_what_its_host_is_told_of_it() {
    let sent = |handed: &[(&str, &str)]| {
        request(handed)
            .map(|one| String::from_utf8_lossy(&one.written()).into_owned())
            .unwrap_or_default()
    };
    assert_eq!(
        sent(&[
            ("URL", "https://api.lemonfiber.app/v4/login"),
            ("HEADER", "X-Key: one two"),
            ("JSON", r#"{"apikey":"é"}"#),
        ]),
        "POST /v4/login HTTP/1.1\r\nHost: api.lemonfiber.app\r\nAccept: */*\r\n\
         Connection: close\r\nX-Key: one two\r\nContent-Type: application/json\r\n\
         Content-Length: 15\r\n\r\n{\"apikey\":\"é\"}"
    );
    assert_eq!(
        sent(&[("URL", "https://api.lemonfiber.app:8443")]),
        "GET / HTTP/1.1\r\nHost: api.lemonfiber.app:8443\r\nAccept: */*\r\n\
         Connection: close\r\n\r\n"
    );
}

#[test]
fn what_no_request_can_hold_is_refused_without_repeating_it() {
    let url = ("URL", "https://api.lemonfiber.app/");
    let broken = format!("X-Key: {SECRET}\r\nHost: another");
    let ours = format!("Content-Length: {SECRET}");
    let nameless = format!(": {SECRET}");
    let asking = format!("https://{HOST}/?key={SECRET}");
    for handed in [
        vec![("JSON", SECRET)],
        vec![url, ("OTHER", SECRET)],
        vec![url, ("HEADER", SECRET)],
        vec![url, ("HEADER", broken.as_str())],
        vec![url, ("HEADER", ours.as_str())],
        vec![url, ("HEADER", nameless.as_str())],
        vec![url, ("THROUGH", "https://egress:3128")],
        vec![url, ("THROUGH", "http://egress")],
        vec![url, ("THROUGH", "http://:3128")],
        vec![url, ("THROUGH", "http://egress:0")],
        vec![("URL", "http://api.lemonfiber.app/")],
        vec![("URL", "https://api.lemonfiber.app:none/")],
        vec![("URL", "https://api.lemonfiber.app:0/")],
        vec![("URL", "https://me@api.lemonfiber.app/")],
        vec![("URL", asking.as_str())],
        vec![("URL", "https://api.lemonfiber.app/a b")],
        vec![("URL", "https://192.0.2.1/")],
        vec![("URL", "https://sonarr/")],
    ] {
        let refused = asked(parts(&handed)).err();
        assert!(
            refused.as_ref().is_some_and(|why| !why.contains(SECRET)),
            "{handed:?}: {refused:?}"
        );
    }
}

#[test]
fn only_a_host_at_public_addresses_alone_is_asked() {
    let at = |last: [u8; 4]| SocketAddr::from((IpAddr::V4(Ipv4Addr::from(last)), 443));
    let (outer, inner) = (at([9, 9, 9, 9]), at([192, 168, 1, 4]));

    assert_eq!(public(HOST, vec![outer]), Ok(vec![outer]));
    for found in [vec![], vec![inner], vec![outer, inner]] {
        assert!(public(HOST, found.clone()).is_err(), "{found:?}");
    }
    assert!(outside("localhost", 443).is_err());
    assert!(outside("no such name", 443).is_err());
}

#[test]
fn the_first_address_that_takes_a_connection_is_the_one_used() -> std::io::Result<()> {
    let listening = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let closed = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?.local_addr()?;
    let open = listening.local_addr()?;

    assert_eq!(connected(&[closed, open])?.peer_addr()?, open);
    assert!(connected(&[closed]).is_err());
    assert!(straight(HOST, &[open]).is_ok());
    let refused = straight(HOST, &[closed]).err();
    assert!(
        refused.as_ref().is_some_and(|why| why.contains(HOST)),
        "{refused:?}"
    );
    assert!(connected(&[]).is_err());
    Ok(())
}

#[test]
fn a_status_is_read_from_an_answer_that_opens_with_one_and_ends_its_headers() {
    let read = |answer: &str| status(&mut Cursor::new(answer.as_bytes().to_vec())).ok();
    assert_eq!(read("HTTP/1.1 401 No\r\nA: b\r\n\r\nbody"), Some(401));
    assert_eq!(read("HTTP/1.1 401 No\r\n"), None);
    assert_eq!(read("SSH-2.0 200\r\n\r\n"), None);
    assert_eq!(read("HTTP/1.1 none\r\n\r\n"), None);
    let endless = "a".repeat(ANSWER_MOST + 8);
    assert!(head(&mut Cursor::new(endless.into_bytes())).is_err());
}

#[test]
fn what_it_came_to_is_one_line() {
    assert_eq!(said(&Ok(401)), "answered 401");
    assert_eq!(said(&Err("no answer".to_owned())), "silent: no answer");
}

/// A host answering `answer` over TLS as [`HOST`], behind an egress answering `carried`.
struct Behind {
    /// Where the egress answers.
    egress: SocketAddr,
    /// The authority the host's certificate is held to.
    roots: PathBuf,
    /// What serves the one request, and what it was sent.
    serving: JoinHandle<std::io::Result<String>>,
}

impl Behind {
    /// The host and the egress, listening.
    fn answering(
        name: &str,
        carried: &'static str,
        answer: &'static str,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        let made = rcgen::generate_simple_self_signed(vec![HOST.to_owned()])?;
        let roots = std::env::temp_dir().join(format!("fence-{name}-{}.pem", std::process::id()));
        std::fs::write(&roots, made.cert.pem())?;
        let key = rustls::pki_types::PrivateKeyDer::try_from(made.signing_key.serialize_der())?;
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let settings = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()?
            .with_no_client_auth()
            .with_single_cert(vec![made.cert.der().clone()], key)?;
        let listening = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let egress = listening.local_addr()?;
        let serving = std::thread::spawn(move || {
            let (mut stream, _) = listening.accept()?;
            let asked = head(&mut stream)?;
            stream.write_all(carried.as_bytes())?;
            let session = ServerConnection::new(Arc::new(settings))
                .map_err(|why| std::io::Error::other(why.to_string()))?;
            served(StreamOwned::new(session, stream), &asked, answer)
        });
        Ok(Self {
            egress,
            roots,
            serving,
        })
    }

    /// The request for `path` of the host through this egress, holding the secret.
    fn request(&self, path: &str) -> Option<Asked> {
        request(&[
            ("URL", &format!("https://{HOST}{path}")),
            ("THROUGH", &format!("http://{}", self.egress)),
            ("JSON", &format!("{{\"apikey\":\"{SECRET}\"}}")),
        ])
    }
}

/// Answer `answer` on `stream` once its request is read, and say what was asked of the egress
/// and of the host.
fn served(
    mut stream: StreamOwned<ServerConnection, TcpStream>,
    asked: &[u8],
    answer: &str,
) -> std::io::Result<String> {
    let mut sent = head(&mut stream)?;
    let mut body = vec![0_u8; SECRET.len() + 13];
    stream.read_exact(&mut body)?;
    sent.extend_from_slice(&body);
    stream.write_all(answer.as_bytes())?;
    stream.flush()?;
    Ok([asked, &sent]
        .map(|one| String::from_utf8_lossy(one).into_owned())
        .concat())
}

#[test]
fn a_host_is_asked_over_tls_through_the_egress_and_only_its_status_is_taken(
) -> Result<(), Box<dyn std::error::Error>> {
    let behind = Behind::answering(
        "taken",
        "HTTP/1.1 200 OK\r\n\r\n",
        "HTTP/1.1 302 Found\r\nLocation: https://another.lemonfiber.app/\r\n\r\n",
    )?;

    let came = behind
        .request("/v4/login")
        .map(|asked| answered(&asked, &behind.roots));

    assert_eq!(came, Some(Ok(302)));
    let sent = behind.serving.join().map_err(|_| "it stopped")??;
    assert!(
        sent.starts_with("CONNECT api.lemonfiber.app:443 HTTP/1.1\r\n"),
        "{sent}"
    );
    assert!(sent.contains("POST /v4/login HTTP/1.1\r\n"), "{sent}");
    assert!(
        sent.ends_with(&format!("{{\"apikey\":\"{SECRET}\"}}")),
        "{sent}"
    );
    std::fs::remove_file(&behind.roots)?;
    Ok(())
}

#[test]
fn a_host_whose_certificate_is_not_vouched_for_is_sent_nothing(
) -> Result<(), Box<dyn std::error::Error>> {
    let behind = Behind::answering(
        "doubted",
        "HTTP/1.1 200 OK\r\n\r\n",
        "HTTP/1.1 200 OK\r\n\r\n",
    )?;
    let other = Behind::answering("other", "", "")?;

    let came = behind
        .request("/")
        .map(|asked| answered(&asked, &other.roots));

    assert!(
        matches!(&came, Some(Err(why)) if why.contains(HOST) && !why.contains(SECRET)),
        "{came:?}"
    );
    let sent = behind.serving.join().map_err(|_| "it stopped")?;
    assert!(sent.is_err(), "{sent:?}");
    std::fs::remove_file(&behind.roots)?;
    std::fs::remove_file(&other.roots)?;
    Ok(())
}

#[test]
fn an_egress_that_carries_it_nowhere_is_said_by_its_name() -> Result<(), Box<dyn std::error::Error>>
{
    let behind = Behind::answering("carried", "HTTP/1.1 403 Forbidden\r\n\r\n", "")?;

    let came = behind
        .request("/")
        .map(|asked| answered(&asked, &behind.roots));

    assert!(
        matches!(&came, Some(Err(why)) if why.contains("answered 403") && !why.contains(SECRET)),
        "{came:?}"
    );
    let gone = request(&[
        ("URL", "https://api.lemonfiber.app/"),
        ("THROUGH", "http://no-such-egress.invalid:3128"),
    ])
    .map(|asked| answered(&asked, &behind.roots));
    assert!(
        matches!(&gone, Some(Err(why)) if why.contains("does not carry it")),
        "{gone:?}"
    );
    std::fs::remove_file(&behind.roots)?;
    Ok(())
}

#[test]
fn a_host_that_cannot_be_found_is_said_by_its_name() -> Result<(), Box<dyn std::error::Error>> {
    let behind = Behind::answering("unfound", "", "")?;
    let came = request(&[("URL", "https://no-such-host.invalid/")])
        .map(|asked| answered(&asked, &behind.roots));
    assert!(
        matches!(&came, Some(Err(why)) if why.contains("no-such-host.invalid cannot be found")),
        "{came:?}"
    );
    std::fs::remove_file(&behind.roots)?;
    Ok(())
}

#[test]
fn authorities_that_cannot_be_read_stop_it_before_anything_is_asked() {
    let nowhere = PathBuf::from("/nowhere/authorities.pem");
    assert!(trusting(&nowhere).is_err());
    let came =
        request(&[("URL", "https://api.lemonfiber.app/")]).map(|asked| answered(&asked, &nowhere));
    assert!(
        matches!(&came, Some(Err(why)) if why.contains("authorities")),
        "{came:?}"
    );
}
