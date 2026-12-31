//! Trying a VPN login in the guard's own image, before lemonfiber keeps it.
//!
//! lemonfiber runs `fence try <seconds> <refusal> <address>… -- <program> <argument>…` once, in
//! a throwaway container of the guard's image, and hands the login over standard input, so it
//! is in no argument and in nothing the engine says of the container. The fence starts itself
//! beside the guard as `fence tried` and then becomes the guard, which stays the container's
//! first process.
//!
//! What runs beside it takes nobody's word that the tunnel is up. It asks the kernel, as a
//! program that waits does, whether every way out but the tunnel is refused, and only then
//! asks for the address the tunnel comes out at. What answers can have come through the
//! tunnel alone. Told to ask nobody, it reads instead whether the tunnel's own interface
//! received anything, which only its far end can have sent: `WireGuard` counts nothing there
//! from an end that does not know the key, and `OpenVPN` has no such interface before its login
//! is taken. It reads what the guard writes, looks in it for the one refusal the guard is
//! known to write, and passes none of it on. After its time it ends the guard, whether or not
//! lemonfiber is still there.

use std::io::{BufRead, Read};
use std::net::IpAddr;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::mpsc::channel;
use std::time::{Duration, Instant};

/// What separates the addresses asked from the program the fence becomes.
const THEN: &str = "--";

/// What the refusal is named where the guard writes none.
const NONE: &str = "-";

/// What is named in place of the addresses where nobody is to be asked.
const NOBODY: &str = "-";

/// The longest a try may be asked to take.
const LONGEST: u64 = 600;

/// The most that is read of a login.
pub const LOGIN_MOST: u64 = 64 * 1024;

/// The longest line of the guard's that is looked in as one.
const LINE_MOST: u64 = 16 * 1024;

/// The most of an answer that is read: an address and nothing longer.
const ANSWER_MOST: u64 = 256;

/// How long an address is given for each step of its answer, in seconds.
const ANSWERS_WITHIN: &str = "5";

/// How long an address is given for its whole answer, whatever the program that fetches it
/// makes of the time it is told.
const GIVEN_UP_AFTER: Duration = Duration::from_secs(10);

/// How long is waited between one look and the next.
pub const BETWEEN: Duration = Duration::from_millis(200);

/// The program the guard's image fetches an address with.
pub const FETCHES: &str = "wget";

/// Where the guard's image keeps its programs.
const PROGRAMS: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

/// One try.
#[derive(Debug, PartialEq, Eq)]
pub struct Try {
    /// What is watched for and asked.
    pub watched: Watched,
    /// The guard's own program.
    pub program: String,
    /// Its arguments.
    pub arguments: Vec<String>,
}

/// What is watched for beside the guard, and what is asked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Watched {
    /// How long the try may take.
    pub within: Duration,
    /// What a line the guard writes holds where its provider refused the login.
    pub refusal: Option<String>,
    /// Each address that answers with the address it is asked from; none where nobody is asked.
    pub addresses: Vec<String>,
}

impl Watched {
    /// It, as `fence tried` reads it.
    #[must_use]
    pub fn arguments(&self) -> Vec<String> {
        [
            self.within.as_secs().to_string(),
            self.refusal.clone().unwrap_or_else(|| NONE.to_owned()),
        ]
        .into_iter()
        .chain(self.addresses.iter().cloned())
        .chain(self.addresses.is_empty().then(|| NOBODY.to_owned()))
        .collect()
    }
}

/// The try `given` names.
///
/// # Errors
///
/// Where it does not name one whole.
pub fn named(given: &[String]) -> Result<Try, String> {
    let split = given.iter().position(|word| word == THEN);
    let parted = split.and_then(|at| Some((given.get(..at)?, given.get(at + 1..)?)));
    let Some((before, [program, arguments @ ..])) = parted else {
        return Err(format!(
            "what is watched for, `{THEN}` and the program to become are named"
        ));
    };
    Ok(Try {
        watched: watched(before)?,
        program: program.clone(),
        arguments: arguments.to_vec(),
    })
}

/// What `given` says is watched for.
///
/// # Errors
///
/// Where it names no time in range, no refusal or `-`, or neither an address asked over HTTP
/// nor `-` alone.
pub fn watched(given: &[String]) -> Result<Watched, String> {
    let wanted = || {
        format!(
            "a time from 1 to {LONGEST} seconds, the refusal the guard writes or `{NONE}`, and \
             at least one http or https address or `{NOBODY}` alone are named"
        )
    };
    let [within, refusal, addresses @ ..] = given else {
        return Err(wanted());
    };
    let within = within
        .parse::<u64>()
        .ok()
        .filter(|seconds| (1..=LONGEST).contains(seconds))
        .ok_or_else(wanted)?;
    let web = |address: &String| {
        ["http://", "https://"]
            .iter()
            .any(|scheme| address.starts_with(scheme))
            && address.bytes().all(|byte| byte.is_ascii_graphic())
    };
    let addresses: &[String] = match addresses {
        [nobody] if nobody == NOBODY => &[],
        [] => return Err(wanted()),
        every => every,
    };
    if refusal.is_empty() || !addresses.iter().all(web) {
        return Err(wanted());
    }
    Ok(Watched {
        within: Duration::from_secs(within),
        refusal: (refusal != NONE).then(|| refusal.clone()),
        addresses: addresses.to_vec(),
    })
}

/// The settings `handed` holds, each `NAME=value` and ended by a zero byte.
///
/// # Errors
///
/// Which one is not, by its number, saying nothing of what it holds.
pub fn settings(handed: &[u8]) -> Result<Vec<(String, String)>, String> {
    let Some((0, held)) = handed.split_last() else {
        return Err("no setting was handed over, or the last one not whole".to_owned());
    };
    held.split(|byte| *byte == 0)
        .enumerate()
        .map(|(index, one)| {
            std::str::from_utf8(one)
                .ok()
                .and_then(|text| text.split_once('='))
                .filter(|(name, _)| is_name(name))
                .map(|(name, value)| (name.to_owned(), value.to_owned()))
                .ok_or_else(|| format!("setting {} is not NAME=value", index + 1))
        })
        .collect()
}

/// Whether `name` is one a setting may have.
fn is_name(name: &str) -> bool {
    name.starts_with(|first: char| first.is_ascii_alphabetic() || first == '_')
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
}

/// What a try came to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CameTo {
    /// The tunnel carried a question and its answer, and comes out at this address where the
    /// answer was one.
    Taken(Option<IpAddr>),
    /// The guard said its provider refused the login.
    Refused,
    /// Nothing came through the tunnel in time, and the last reason nothing did.
    Silent(String),
}

impl CameTo {
    /// It, as the one line lemonfiber reads.
    #[must_use]
    pub fn said(&self) -> String {
        match self {
            Self::Taken(Some(address)) => format!("taken {address}"),
            Self::Taken(None) => "taken".to_owned(),
            Self::Refused => "refused".to_owned(),
            Self::Silent(why) => format!("silent: {why}"),
        }
    }
}

/// Look every `between` for as long as `within` whether every way out but the tunnel is
/// refused, as `held` answers, and `ask` for the address it comes out at once it is; what
/// answers counts only where they are refused still. Ends at once where `refused` answers that
/// the guard said its login was.
pub fn came_to(
    (within, between): (Duration, Duration),
    held: &dyn Fn() -> Result<(), String>,
    ask: &dyn Fn() -> Result<Option<IpAddr>, String>,
    refused: &dyn Fn() -> bool,
) -> CameTo {
    let began = Instant::now();
    loop {
        let looked = held().and_then(|()| {
            let answered = ask()?;
            held().map(|()| answered)
        });
        if refused() {
            return CameTo::Refused;
        }
        match looked {
            Ok(address) => return CameTo::Taken(address),
            Err(why) if began.elapsed() >= within => return CameTo::Silent(why),
            Err(_) => std::thread::sleep(between),
        }
    }
}

/// Read `written` to its end, and `tell` once where a line of it holds `refusal`.
pub fn read(written: &mut dyn BufRead, refusal: Option<&str>, tell: &dyn Fn()) {
    let mut told = false;
    let mut line = Vec::new();
    loop {
        line.clear();
        match (&mut *written).take(LINE_MOST).read_until(b'\n', &mut line) {
            Ok(0) | Err(_) => return,
            Ok(_) => {
                let holds =
                    refusal.is_some_and(|said| String::from_utf8_lossy(&line).contains(said));
                if holds && !told {
                    tell();
                    told = true;
                }
            }
        }
    }
}

/// Whether an interface among those listed at `listed` that is a tunnel's received anything.
///
/// # Errors
///
/// That none did, or why they cannot be read.
pub fn carried(listed: &Path) -> Result<Option<IpAddr>, String> {
    if crate::waiting::received(listed)? {
        Ok(None)
    } else {
        Err("the tunnel has received nothing".to_owned())
    }
}

/// Ask each of `addresses` in turn, with the guard's own `program` that fetches one, for the
/// address it is asked from, and answer the first that came; nothing where what came was no
/// address.
///
/// # Errors
///
/// Why the last of them did not answer.
pub fn asked(program: &str, addresses: &[String]) -> Result<Option<IpAddr>, String> {
    let mut why = "no address was named to ask".to_owned();
    for address in addresses {
        match fetched(program, address, GIVEN_UP_AFTER) {
            Ok(body) => return Ok(body.trim().parse().ok()),
            Err(because) => why = because,
        }
    }
    Err(why)
}

/// What `address` answered `program`, which is ended where that takes longer than `within`.
///
/// # Errors
///
/// Why nothing came.
fn fetched(program: &str, address: &str, within: Duration) -> Result<String, String> {
    let mut child = Command::new(program)
        .args(["-t", "1", "-T", ANSWERS_WITHIN, "-qO-", address])
        .env_clear()
        .env("PATH", PROGRAMS)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|why| format!("{program} cannot be started: {why}"))?;
    let (tell, told) = channel();
    let written = child.stdout.take();
    std::thread::spawn(move || {
        let mut body = Vec::new();
        let _ = written.map(|answer| answer.take(ANSWER_MOST).read_to_end(&mut body));
        tell.send(body)
    });
    let body = told.recv_timeout(within).unwrap_or_else(|_| {
        let _ = child.kill();
        Vec::new()
    });
    let ended = child.wait().is_ok_and(|ended| ended.success());
    let cut = body.len() as u64 == ANSWER_MOST;
    if body.is_empty() || !(cut || ended) {
        return Err(format!("{address} did not answer through the tunnel"));
    }
    Ok(String::from_utf8_lossy(&body).into_owned())
}

#[cfg(test)]
mod tests;
