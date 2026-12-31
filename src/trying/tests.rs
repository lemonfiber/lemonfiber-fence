use std::cell::Cell;
use std::io::{BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr};
use std::os::unix::fs::PermissionsExt as _;
use std::time::Duration;

use super::{asked, came_to, fetched, named, read, settings, watched, CameTo, Try, Watched};

/// `words` as they stand on a command line.
fn words(words: &[&str]) -> Vec<String> {
    words.iter().map(|&word| word.to_owned()).collect()
}

/// Where the tunnel comes out.
const EXIT: IpAddr = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7));

/// A try long enough to look several times.
const PACE: (Duration, Duration) = (Duration::from_millis(40), Duration::from_millis(1));

/// The try, what is watched for in it and the guard's program are read apart.
#[test]
fn a_try_names_what_is_watched_for_and_the_guard() {
    let given = words(&[
        "60",
        "AUTH_FAILED",
        "https://one.example",
        "http://two.example",
        "--",
        "/init",
        "--",
        "run",
    ]);
    let whole = Watched {
        within: Duration::from_mins(1),
        refusal: Some("AUTH_FAILED".to_owned()),
        addresses: words(&["https://one.example", "http://two.example"]),
    };
    assert_eq!(watched(&whole.arguments()), Ok(whole.clone()));
    assert_eq!(
        named(&given),
        Ok(Try {
            watched: whole,
            program: "/init".to_owned(),
            arguments: words(&["--", "run"]),
        })
    );
    let unrefusing = watched(&words(&["600", "-", "https://one.example"]));
    assert_eq!(unrefusing.as_ref().map(|one| one.refusal.clone()), Ok(None));
    assert_eq!(
        unrefusing.map(|one| one.arguments()),
        Ok(words(&["600", "-", "https://one.example"]))
    );
}

/// Told to ask nobody, a try names no address and is written the same way again.
#[test]
fn a_try_may_ask_nobody() {
    let given = words(&["60", "AUTH_FAILED", "-"]);
    let asking = watched(&given);
    assert_eq!(
        asking.as_ref().map(|one| one.addresses.clone()),
        Ok(Vec::new())
    );
    assert_eq!(asking.map(|one| one.arguments()), Ok(given));
}

/// Anything short of one is refused, and an address is one a fetch cannot read as anything else.
#[test]
fn what_is_not_a_whole_try_is_refused() {
    for given in [
        &["60", "-", "https://one.example"][..],
        &["60", "-", "https://one.example", "--"],
        &["--", "/init"],
        &["60", "--", "/init"],
        &["60", "-", "--", "/init"],
        &["60", "-", "-", "https://one.example", "--", "/init"],
        &["60", "-", "https://one.example", "-", "--", "/init"],
        &["0", "-", "https://one.example", "--", "/init"],
        &["601", "-", "https://one.example", "--", "/init"],
        &["a", "-", "https://one.example", "--", "/init"],
        &["60", "", "https://one.example", "--", "/init"],
        &["60", "-", "-O/etc/passwd", "--", "/init"],
        &["60", "-", "https://one.example/a b", "--", "/init"],
    ] {
        assert!(named(&words(given)).is_err(), "{given:?}");
    }
}

/// Each setting is read whole, whatever its value holds, and one that is not is named by its
/// number alone.
#[test]
fn settings_are_read_whole_and_never_repeated() {
    assert_eq!(
        settings(b"KEY=a=b\nc\0_OTHER=\0"),
        Ok(vec![
            ("KEY".to_owned(), "a=b\nc".to_owned()),
            ("_OTHER".to_owned(), String::new()),
        ])
    );
    for (handed, number) in [
        (&b"KEY=a\0secret\0"[..], Some("setting 2")),
        (b"=secret\0", Some("setting 1")),
        (b"1KEY=secret\0", Some("setting 1")),
        (b"A KEY=secret\0", Some("setting 1")),
        (b"KEY=\xffsecret\0", Some("setting 1")),
        (b"KEY=secret", None),
        (b"", None),
    ] {
        let why = settings(handed).err().unwrap_or_default();
        assert!(!why.is_empty() && !why.contains("secret"), "{why}");
        assert!(number.is_none_or(|number| why.contains(number)), "{why}");
    }
}

/// Nothing is asked before every way out is refused, and what comes is the address.
#[test]
fn the_tunnel_is_asked_only_once_every_other_way_out_is_refused() {
    let looks = Cell::new(0);
    let asks = Cell::new(0);
    let outcome = came_to(
        PACE,
        &|| {
            looks.set(looks.get() + 1);
            if looks.get() < 3 {
                Err("open".to_owned())
            } else {
                Ok(())
            }
        },
        &|| {
            assert!(looks.get() >= 3, "asked while a way out was open");
            asks.set(asks.get() + 1);
            Ok(Some(EXIT))
        },
        &|| false,
    );
    assert_eq!(outcome, CameTo::Taken(Some(EXIT)));
    assert_eq!((looks.get(), asks.get()), (4, 1));
}

/// An answer that came while a way out was open again proves nothing.
#[test]
fn an_answer_counts_only_where_every_way_out_is_refused_after_it_too() {
    let looks = Cell::new(0);
    let outcome = came_to(
        PACE,
        &|| {
            looks.set(looks.get() + 1);
            if looks.get() % 2 == 1 {
                Ok(())
            } else {
                Err("a way out is open".to_owned())
            }
        },
        &|| Ok(Some(EXIT)),
        &|| false,
    );
    assert_eq!(outcome, CameTo::Silent("a way out is open".to_owned()));
}

/// A refusal ends it at once, and silence ends it after its time with the last reason.
#[test]
fn a_refusal_ends_it_and_silence_says_the_last_reason() {
    let hour = (Duration::from_hours(1), Duration::from_millis(1));
    let silent = || Err("nothing answered".to_owned());
    assert_eq!(
        came_to(hour, &|| Ok(()), &silent, &|| true),
        CameTo::Refused
    );
    assert_eq!(
        came_to(PACE, &|| Ok(()), &silent, &|| false),
        CameTo::Silent("nothing answered".to_owned())
    );
}

/// What it came to is one line.
#[test]
fn what_it_came_to_is_one_line() {
    for (outcome, said) in [
        (CameTo::Taken(Some(EXIT)), "taken 203.0.113.7"),
        (CameTo::Taken(None), "taken"),
        (CameTo::Refused, "refused"),
        (CameTo::Silent("why".to_owned()), "silent: why"),
    ] {
        assert_eq!(outcome.said(), said);
    }
}

/// What the guard writes is read to its end, and the refusal told of once.
#[test]
fn the_guards_refusal_is_looked_for_in_everything_it_writes() {
    let told = Cell::new(0);
    let tell = || told.set(told.get() + 1);
    let long = "x".repeat(40_000);
    let written = format!("{long}\n\u{fffd}\nAUTH: AUTH_FAILED\nAUTH_FAILED again\n");
    let mut reader = BufReader::new(written.as_bytes());
    read(&mut reader, Some("AUTH_FAILED"), &tell);
    assert_eq!(told.get(), 1);
    let mut left = String::new();
    assert_eq!(reader.read_to_string(&mut left).ok(), Some(0));
    read(&mut BufReader::new(written.as_bytes()), None, &tell);
    let well = &b"all is well\n"[..];
    read(&mut BufReader::new(well), Some("AUTH_FAILED"), &tell);
    assert_eq!(told.get(), 1);
}

/// A program in a directory of its own that answers as `script` does.
fn program(name: &str, script: &str) -> std::io::Result<(String, std::path::PathBuf)> {
    let directory = std::env::temp_dir().join(format!("fence-try-{name}-{}", std::process::id()));
    std::fs::create_dir_all(&directory)?;
    let at = directory.join("fetch");
    let mut file = std::fs::File::create(&at)?;
    write!(file, "#!/bin/sh\n{script}\n")?;
    drop(file);
    std::fs::set_permissions(&at, std::fs::Permissions::from_mode(0o755))?;
    Ok((at.display().to_string(), directory))
}

/// Each address is asked in turn until one answers, and what is no address is still an answer.
#[test]
fn each_address_is_asked_in_turn_until_one_answers() -> std::io::Result<()> {
    let (fetch, directory) = program(
        "turn",
        "case \"$6\" in\n\
         *silent*) exit 1;;\n\
         *empty*) exit 0;;\n\
         *page*) echo '<html>';;\n\
         *long*) while echo aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa; do :; done; exit 1;;\n\
         *) echo ' 203.0.113.7 ';;\n\
         esac",
    )?;
    let ask = |addresses: &[&str]| asked(&fetch, &words(addresses));
    assert_eq!(
        ask(&["https://silent.example", "https://one.example"]),
        Ok(Some(EXIT))
    );
    assert_eq!(ask(&["https://page.example"]), Ok(None));
    assert_eq!(ask(&["https://long.example"]), Ok(None));
    let why = ask(&["https://silent.example", "https://empty.example"]);
    assert_eq!(
        why,
        Err("https://empty.example did not answer through the tunnel".to_owned())
    );
    assert!(ask(&[]).is_err());
    let missing = asked("/nowhere/fetch", &words(&["https://one.example"]));
    assert!(missing.is_err_and(|why| why.contains("cannot be started")));
    std::fs::remove_dir_all(directory)
}

/// A program that goes on asking past its time is ended, and what it asked did not answer.
#[test]
fn a_fetch_that_outlasts_its_time_is_ended() -> std::io::Result<()> {
    let (fetch, directory) = program("outlasting", "exec sleep 30")?;
    let began = std::time::Instant::now();

    let answered = fetched(&fetch, "https://stuck.example", Duration::from_millis(50));

    assert!(answered.is_err_and(|why| why.contains("did not answer")));
    assert!(began.elapsed() < Duration::from_secs(10));
    std::fs::remove_dir_all(directory)
}
