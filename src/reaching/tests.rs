use std::io::Read as _;
use std::net::{Ipv4Addr, TcpListener};
use std::time::Duration;

use super::{named, reached, said};

const HERE: &str = "127.0.0.1\thost.docker.internal\n";
const PATIENCE: Duration = Duration::from_secs(5);

/// One port is named, in decimal from 1 to 65535.
#[test]
fn one_port_is_named() {
    assert_eq!(named(Some("41234")), Ok(41234));
    for wrong in [
        None,
        Some(""),
        Some("0"),
        Some("65536"),
        Some("80-90"),
        Some("080"),
    ] {
        assert_eq!(
            named(wrong),
            Err("a port from 1 to 65535 is named, and nothing else".to_owned())
        );
    }
}

/// A connection that opens is said to have reached the core, and carries nothing.
#[test]
fn a_connection_that_opens_reaches_the_core_and_sends_nothing() -> std::io::Result<()> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let port = listener.local_addr()?.port();
    let heard = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept()?;
        let mut taken = Vec::new();
        stream.read_to_end(&mut taken).map(|_| taken)
    });
    let answered = reached(HERE, port, PATIENCE);
    assert_eq!(answered, Ok(()));
    assert_eq!(said(&answered), "reached");
    assert_eq!(heard.join().ok().transpose()?, Some(Vec::new()));
    Ok(())
}

/// Nothing listening there, or no one address to ask, is said with why.
#[test]
fn a_connection_that_does_not_open_says_why() -> std::io::Result<()> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let port = listener.local_addr()?.port();
    drop(listener);
    let answered = said(&reached(HERE, port, PATIENCE));
    assert!(
        answered.starts_with(&format!("unreached 127.0.0.1:{port} does not answer: ")),
        "{answered}"
    );
    assert_eq!(
        said(&reached("", port, PATIENCE)),
        "unreached /etc/hosts gives host.docker.internal no address"
    );
    Ok(())
}
