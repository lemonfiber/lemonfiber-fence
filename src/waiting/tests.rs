use std::cell::Cell;
use std::net::{Ipv4Addr, SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::time::Duration;

use nix::errno::Errno;
use nix::sys::signal::{raise, SigSet, Signal};
use socket2::{Domain, Socket, Type};

use super::{
    addressed, became, because, ethernet, handed_back, judged, kept, listening, look, named,
    received, refused_at, told, until, whole, Asked, Held, Pace, Sent, Unstarted,
};

fn given(words: &[&str]) -> Vec<String> {
    words.iter().map(|&word| word.to_owned()).collect()
}

/// A listing of interfaces of its own beneath the build's scratch directory.
struct Listed(PathBuf);

impl Listed {
    fn of(named: &str, interfaces: &[(&str, &str, &str)]) -> std::io::Result<Self> {
        let root = std::env::temp_dir().join(format!("fence-wait-{named}-{}", std::process::id()));
        for (name, kind, index) in interfaces {
            std::fs::create_dir_all(root.join(name))?;
            std::fs::write(root.join(name).join("type"), kind)?;
            std::fs::write(root.join(name).join("ifindex"), index)?;
        }
        std::fs::create_dir_all(&root)?;
        Ok(Self(root))
    }

    fn at(&self) -> &Path {
        &self.0
    }
}

impl Drop for Listed {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The guard's port or none, and the program with every argument as it is given.
#[test]
fn the_guards_port_and_the_program_are_named() {
    assert_eq!(
        named(&given(&["8000", "no-resolver", "/init", "", "--flag"])),
        Ok(Held {
            port: Some(8000),
            resolver: true,
            program: "/init".to_owned(),
            arguments: given(&["", "--flag"]),
        })
    );
    assert_eq!(
        named(&given(&["-", "-", "serve"])),
        Ok(Held {
            port: None,
            resolver: false,
            program: "serve".to_owned(),
            arguments: Vec::new(),
        })
    );
    for wrong in [
        &[][..],
        &["8000", "-"],
        &["8000", "/init", "serve"],
        &["0", "-", "/init"],
        &["", "-", "/init"],
        &["/init", "-", "-"],
    ] {
        assert!(named(&given(wrong)).is_err(), "{wrong:?}");
    }
}

/// Only the kernel's own refusal counts as one, and an interface that is down, or an error
/// nobody expected, never does.
#[test]
fn only_a_refusal_of_the_kernels_own_counts() {
    assert_eq!(
        because("it broke")(Errno::EPERM),
        "it broke: Operation not permitted"
    );
    assert_eq!(kept(Err(Errno::EPERM)), Sent::Refused);
    assert_eq!(kept(Err(Errno::ENETUNREACH)), Sent::Unrouted);
    for unsourced in [Errno::EADDRNOTAVAIL, Errno::EAFNOSUPPORT] {
        assert_eq!(kept(Err(unsourced)), Sent::Unsourced);
    }
    assert_eq!(kept(Ok(())), Sent::Unrefused);
    for unexpected in [Errno::ENETDOWN, Errno::EINVAL, Errno::EACCES] {
        assert_eq!(kept(Err(unexpected)), Sent::Unrefused);
    }
}

/// One byte sent out of `name`, over IPv6 where `six`, with an address of that kind where
/// `addressed`.
fn asked(name: &str, six: bool, addressed: bool, sent: Sent) -> Asked {
    Asked {
        name: name.to_owned(),
        six,
        addressed,
        sent,
    }
}

/// An interface whose IPv6 address is still being tried out is no way out that is closed,
/// however well IPv4 is refused.
#[test]
fn an_address_that_comes_into_use_later_has_to_be_refused_first() {
    let four = asked("eth0", false, true, Sent::Refused);
    let open = Err("the way out of eth0 over IPv6 is not refused yet".to_owned());

    let trying = asked("eth0", true, true, Sent::Unsourced);
    assert_eq!(judged(&[four.clone(), trying]), open);
    let refused = asked("eth0", true, true, Sent::Refused);
    assert_eq!(judged(&[four.clone(), refused]), Ok(()));
    let none = asked("eth0", true, false, Sent::Unsourced);
    assert_eq!(judged(&[four.clone(), none]), Ok(()));
    let inside = asked("eth0", true, true, Sent::Unrouted);
    assert_eq!(judged(&[four, inside]), Ok(()));
}

/// Over IPv4 an interface with an address is refused, whatever else the kernel answers.
#[test]
fn an_ipv4_address_has_to_be_refused() {
    for (sent, addressed, held) in [
        (Sent::Refused, true, true),
        (Sent::Unrouted, true, false),
        (Sent::Unsourced, true, false),
        (Sent::Unrefused, true, false),
        (Sent::Unrouted, false, true),
        (Sent::Unsourced, false, true),
        (Sent::Unrefused, false, false),
    ] {
        let judged = judged(&[
            asked("eth0", false, true, Sent::Refused),
            asked("eth1", false, addressed, sent),
        ]);
        assert_eq!(judged.is_ok(), held, "{sent:?} {addressed}");
    }
}

/// A network with no way out that is refused was closed by nobody.
#[test]
fn a_network_is_held_where_something_is_refused_and_nothing_let_go() {
    for nothing in [&[][..], &[asked("eth0", false, false, Sent::Unrouted)]] {
        assert_eq!(
            judged(nothing),
            Err("the network has no interface whose way out is refused".to_owned())
        );
    }
}

/// The addresses of an interface are the kernel's own: loopback has one of IPv4, and an
/// interface that is not there has none.
#[test]
fn an_interfaces_addresses_are_read_from_the_kernel() {
    assert_eq!(addressed("lo", false), Ok(true));
    for six in [false, true] {
        assert_eq!(addressed("nothing0", six), Ok(false));
    }
}

/// What an Ethernet interface or the loopback received is no tunnel's, and one that cannot be
/// read is not taken for one that received nothing.
#[test]
fn only_what_a_tunnel_received_counts_as_received() -> std::io::Result<()> {
    let listed = Listed::of(
        "received",
        &[
            ("eth0", "1", "2"),
            ("lo", "772", "1"),
            ("wg0", "65534", "3"),
        ],
    )?;
    let counted = |name: &str, bytes: &str| {
        let at = listed.at().join(name).join("statistics");
        std::fs::create_dir_all(&at)?;
        std::fs::write(at.join("rx_bytes"), bytes)
    };
    counted("eth0", "900\n")?;
    counted("lo", "900\n")?;
    assert!(received(listed.at()).is_err_and(|why| why.contains("wg0")));
    counted("wg0", "0\n")?;
    assert_eq!(received(listed.at()), Ok(false));
    assert!(crate::trying::carried(listed.at()).is_err_and(|why| why.contains("nothing")));
    counted("wg0", "92\n")?;
    assert_eq!(crate::trying::carried(listed.at()), Ok(None));
    let beyond = Listed::of("beyond", &[("eth0", "1", "99999999999")])?;
    assert!(ethernet(beyond.at()).is_err_and(|why| why.contains("eth0")));
    Ok(())
}

/// The Ethernet interfaces are listed, and neither loopback nor a tunnel; one that cannot be
/// read holds everything back.
#[test]
fn every_ethernet_interface_is_asked_and_no_tunnel() -> std::io::Result<()> {
    let listed = Listed::of(
        "kinds",
        &[
            ("lo", "772\n", "1\n"),
            ("tun0", "65534\n", "3\n"),
            ("eth1", "1\n", "7\n"),
            ("eth0", "1\n", "2\n"),
        ],
    )?;
    assert_eq!(
        ethernet(listed.at()),
        Ok(vec![("eth0".to_owned(), 2), ("eth1".to_owned(), 7)])
    );
    let unread = Listed::of("unread", &[("eth0", "one\n", "2\n")])?;
    assert_eq!(
        ethernet(unread.at()),
        Err("the interface eth0 cannot be read".to_owned())
    );
    assert!(ethernet(Path::new("/nowhere/at/all"))
        .is_err_and(|why| why.starts_with("the network's interfaces cannot be listed: ")));
    Ok(())
}

/// The guard's port is asked before anything is sent, and an answering guard does not stand
/// in for a network that is held. The silent port is one held without listening on it, which
/// nothing else on the machine can come to answer on meanwhile.
#[test]
fn a_guard_that_answers_is_not_yet_a_network_that_is_held() -> std::io::Result<()> {
    let listed = Listed::of("none", &[("lo", "772\n", "1\n")])?;
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let port = listener.local_addr()?.port();
    let held = named(&given(&[&port.to_string(), "-", "/init"])).map_err(std::io::Error::other)?;
    assert_eq!(
        look(&held, listed.at()),
        Err("the network has no interface whose way out is refused".to_owned())
    );
    let taken = Socket::new(Domain::IPV4, Type::STREAM, None)?;
    taken.bind(&SocketAddr::from((Ipv4Addr::LOCALHOST, 0)).into())?;
    let port = taken
        .local_addr()?
        .as_socket()
        .map_or(0, |address| address.port());
    let held = named(&given(&[&port.to_string(), "-", "/init"])).map_err(std::io::Error::other)?;
    let looked = look(&held, listed.at());
    let silent = format!("nothing answers on port {port} yet: ");
    assert!(
        looked.as_ref().is_err_and(|why| why.starts_with(&silent)),
        "{looked:?}"
    );
    Ok(())
}

/// An interface nothing refuses is one a program waits for, over IPv4 and IPv6: here
/// loopback, listed as if it led out.
#[test]
fn a_way_out_nothing_refuses_holds_the_program_back() -> std::io::Result<()> {
    let index = std::fs::read_to_string("/sys/class/net/lo/ifindex")?;
    let listed = Listed::of("open", &[("lo", "1\n", &index)])?;
    let held = named(&given(&["-", "-", "/init"])).map_err(std::io::Error::other)?;
    assert_eq!(
        look(&held, listed.at()),
        Err("the way out of lo over IPv4 is not refused yet".to_owned())
    );
    Ok(())
}

/// A resolver nothing refuses holds back only the program whose guard is said to end by
/// refusing it, and is told from one that is.
#[test]
fn a_resolver_that_is_not_refused_yet_is_waited_for_where_the_guard_refuses_it(
) -> std::io::Result<()> {
    let listed = Listed::of("resolver", &[])?;
    for (word, why) in [
        (
            "no-resolver",
            "the engine's own resolver is not refused yet: ",
        ),
        ("-", "the network has no interface"),
    ] {
        let held = named(&given(&["-", word, "/init"])).map_err(std::io::Error::other)?;
        assert!(
            look(&held, listed.at()).is_err_and(|said| said.starts_with(why)),
            "{word}"
        );
    }
    let listener = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
    let std::net::SocketAddr::V4(at) = listener.local_addr()? else {
        return Ok(());
    };
    assert_eq!(refused_at(at), Err("it was let go".to_owned()));
    let nowhere = std::net::SocketAddrV4::new(Ipv4Addr::BROADCAST, 53);
    assert!(refused_at(nowhere).is_err());
    let answered = |number| became(Err(std::io::Error::from_raw_os_error(number)));
    assert_eq!(answered(Errno::EPERM as i32), Ok(()));
    assert!(answered(Errno::ENETUNREACH as i32).is_err());
    assert!(became(Err(std::io::Error::other("of no number"))).is_err());
    Ok(())
}

/// Waiting for `patience` in all, said after `aloud`, without a pause.
const fn pace(patience: Duration, aloud: Duration) -> Pace {
    Pace {
        patience,
        aloud,
        between: Duration::ZERO,
    }
}

/// It goes on looking until the network is held, saying so once where it lasts, and gives up
/// with the last reason.
#[test]
fn it_waits_until_the_network_is_held_or_says_why_it_was_not() {
    let looks = Cell::new(0);
    let third = || {
        looks.set(looks.get() + 1);
        if looks.get() == 3 {
            Ok(())
        } else {
            Err("not yet".to_owned())
        }
    };
    let never = || false;
    let said = Cell::new(0);
    let say = |why: &str| said.set(said.get() + why.len());
    let minute = Duration::from_mins(1);
    assert_eq!(until(pace(minute, minute), &third, &never, &say), Ok(false));
    assert_eq!((looks.get(), said.get()), (3, 0));
    looks.set(0);
    assert_eq!(
        until(pace(minute, Duration::ZERO), &third, &never, &say),
        Ok(true)
    );
    assert_eq!((looks.get(), said.get()), (3, "not yet".len()));
    let not_yet = || Err("not yet".to_owned());
    assert_eq!(
        until(pace(Duration::ZERO, minute), &not_yet, &never, &say),
        Err(Unstarted::Late("not yet".to_owned()))
    );
}

/// Told to end, it ends at once and starts nothing, even where the network is held by then.
#[test]
fn it_ends_where_it_is_told_to_while_it_waits() {
    for look in [Ok(()), Err("not yet".to_owned())] {
        assert_eq!(
            until(
                pace(Duration::from_mins(1), Duration::ZERO),
                &|| look.clone(),
                &|| true,
                &|_| ()
            ),
            Err(Unstarted::Ended)
        );
    }
}

/// The engine's stop is heard where a program would never have asked for it.
#[test]
fn a_signal_that_ends_a_program_is_heard() {
    let heard = listening().map(|listener| {
        let before = told(&listener);
        let raised = raise(Signal::SIGTERM).is_ok();
        let heard = (before, raised, told(&listener), told(&listener));
        (heard, handed_back(listener))
    });
    assert_eq!(heard, Ok(((false, true, true, false), Ok(()))));
    let held_back = SigSet::thread_get_mask().map(|mask| mask.contains(Signal::SIGTERM));
    assert_eq!(held_back, Ok(false));
}

/// The program in the volume is this image's to the byte, and one everybody may run.
#[test]
fn half_a_program_or_another_is_not_this_images() -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt as _;

    let listed = Listed::of("whole", &[])?;
    let (here, there) = (listed.at().join("here"), listed.at().join("there"));
    std::fs::write(&here, "the whole program")?;
    std::fs::write(&there, "the whole program")?;
    std::fs::set_permissions(&there, std::fs::Permissions::from_mode(0o755))?;
    assert_eq!(whole(&here, &there), Ok(()));
    std::fs::set_permissions(&there, std::fs::Permissions::from_mode(0o700))?;
    assert!(whole(&here, &there).is_err_and(|why| why.ends_with("cannot be run by everybody")));
    std::fs::write(&there, "the whole")?;
    assert!(whole(&here, &there).is_err_and(|why| why.ends_with("is not this image's program")));
    std::fs::remove_file(&there)?;
    assert!(whole(&here, &there).is_err_and(|why| why.contains("cannot be read: ")));
    Ok(())
}
