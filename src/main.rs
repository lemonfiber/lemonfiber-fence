//! The fence: it holds a service's network namespace to rules, and holds nothing else.
//!
//! Run with no arguments, it reads the host addresses it is handed, puts the rules
//! refusing every private address in place, reads them back, and then waits for as long
//! as the namespace is wanted. Run as `fence stack`, it does the same with the rules
//! passing only what is inside the stack's networks, read from the subnets and gateways
//! it is handed beside the host's addresses, and then answers the namespace's DNS
//! questions itself, passing on only those for the stack's names it is handed; asked to
//! report its refusals, it also holds the let-through it is handed and writes a line for
//! each question and connection it refuses. It exits where any of that fails, so the
//! service written behind it never starts in a namespace the rules do not hold. Handed the
//! core's address and port, either lets a new TCP connection through to them and to nothing
//! else its rules refuse, where its hosts file gives the engine's host that address. Run as
//! `fence health`, it asks the kernel whether any of its rulesets is still in force whole.
//! Run as `fence nftables`, it puts the rules refusing every private address in place
//! under a table of its own, reads them back and takes them away again, and prints `held`
//! where all of that succeeded and why not where it did not; as `fence nftables reported`,
//! it does the same with the rules holding a service inside the stack and reporting its
//! refusals, listening for them first. Run as `fence
//! addresses`, it prints the addresses of the host whose network it is on and installs
//! nothing. Run as `fence gateway`, it prints the address its hosts file gives the engine's
//! host, and why a fence would let nothing through to it where it would not, and installs
//! nothing. Run as `fence reach <port>`, it opens one connection to that address on that
//! port, sends nothing, and prints `reached`, or `unreached` and why. Run as `fence
//! program`, it prints `held` where the volume mounted at `/lemonfiber` holds this very
//! program and why not where it does not. Run as `fence
//! resolver`, it prints `refused` where the rules of its network refuse the engine's own
//! resolver, and `open` and why where they do not. Run as `fence
//! wait <port> <resolver> <program> <argument>…`, it waits until the network it was started in refuses
//! everything its guard does not carry, and becomes the program. Run as `fence
//! try <seconds> <refusal> <address>… -- <program> <argument>…`, it reads settings from
//! standard input, becomes that program, a guard, with them, and leaves itself beside it as
//! `fence tried`, which prints `taken` and the address the guard's tunnel comes out at,
//! `refused`, or `silent` and why, and ends the guard. With `-` in place of the addresses it
//! asks nobody, and prints `taken` once the tunnel itself received something. Run as `fence
//! present <standing>`, it reads one request holding a secret from standard input, asks the
//! host it names once its network is held as the standing says, and prints `answered` and the
//! status, or `silent` and why. Run as `fence
//! render-group`, it prints the id of the group owning the host's
//! render devices, or nothing where there are none, and installs nothing. Run as `fence
//! ask <method> <port> <path>`, it asks the service on `127.0.0.1` at that port, prints
//! its status, its `content-type` and its body, and installs nothing.

mod addresses;
mod applying;
mod ask;
mod discovery;
mod names;
mod opening;
mod passes;
mod presenting;
mod reaching;
mod refusals;
mod render_group;
mod resolving;
mod rules;
mod trying;
mod waiting;

use std::io::Read as _;
use std::os::unix::process::CommandExt as _;
use std::process::ExitCode;

fn main() -> ExitCode {
    match std::env::args().nth(1).as_deref() {
        None => fence(),
        Some("stack") => held_inside(),
        Some("health") => match applying::holding_any(&applying::NFT, rules::TABLE) {
            Ok(()) => ExitCode::SUCCESS,
            Err(why) => {
                eprintln!("fence: {why}");
                ExitCode::FAILURE
            }
        },
        Some("nftables") => match std::env::args().nth(2).as_deref() {
            None => probe(applying::probed(&applying::NFT)),
            Some(PROBED_REPORTING) => probe(applying::probed_reported(&applying::NFT, &|| {
                refusals::listening().map(drop)
            })),
            Some(other) => {
                eprintln!(
                    "fence: {other:?} is not a ruleset to probe; run `nftables` alone or with \
                     `{PROBED_REPORTING}`"
                );
                ExitCode::from(2)
            }
        },
        Some("addresses") => match addresses::asked(&|path| std::fs::read_to_string(path), &|| {
            listed(&addresses::IP)
        }) {
            Ok(held) => {
                for address in held {
                    println!("{address}");
                }
                ExitCode::SUCCESS
            }
            Err(why) => {
                eprintln!("fence: {why}");
                ExitCode::FAILURE
            }
        },
        Some("gateway") => match hosts().and_then(|file| opening::answered(&file)) {
            Ok(answer) => {
                print!("{answer}");
                ExitCode::SUCCESS
            }
            Err(why) => {
                println!("{why}");
                ExitCode::FAILURE
            }
        },
        Some("reach") => reach(&std::env::args().skip(2).collect::<Vec<_>>()),
        Some("program") => probe(
            std::env::current_exe()
                .map_err(|why| format!("this program cannot be found: {why}"))
                .and_then(|here| waiting::whole(&here, std::path::Path::new(waiting::PROGRAM))),
        ),
        Some("resolver") => resolver(),
        Some("wait") => wait(&given()),
        Some("try") => trying(&given()),
        Some("tried") => tried(&given()),
        Some("present") => present(&given()),
        Some("render-group") => match render_group::asked(&render_group::listed) {
            Ok(group) => {
                if let Some(group) = group {
                    println!("{group}");
                }
                ExitCode::SUCCESS
            }
            Err(why) => {
                eprintln!("fence: {why}");
                ExitCode::FAILURE
            }
        },
        Some("ask") => {
            let given: Vec<String> = std::env::args().skip(2).collect();
            let answered = ask::named(
                given.first().map(String::as_str),
                given.get(1).map(String::as_str),
                given.get(2).map(String::as_str),
            )
            .and_then(|request| ask::asked(&request));
            match answered {
                Ok(answer) => {
                    let mut out = std::io::stdout().lock();
                    match std::io::Write::write_all(&mut out, &ask::printed(&answer)) {
                        Ok(()) => ExitCode::SUCCESS,
                        Err(_) => ExitCode::FAILURE,
                    }
                }
                Err(why) => {
                    eprintln!("fence: {why}");
                    ExitCode::FAILURE
                }
            }
        }
        Some(other) => unknown(other),
    }
}

/// Say that `other` is no command, and which are.
fn unknown(other: &str) -> ExitCode {
    eprintln!(
        "fence: {other:?} is not a command; run it with none, with `stack`, with `health`, with \
         `nftables`, with `addresses`, with `gateway`, with `reach`, with `program`, with \
         `resolver`, with `wait`, with `try`, with `tried`, with `present`, with \
         `render-group` or with `ask`"
    );
    ExitCode::from(2)
}

/// The ruleset `fence nftables` probes where it is named, beside the one refusing every
/// private address: the one holding a service inside the stack and reporting its refusals.
const PROBED_REPORTING: &str = "reported";

/// Say whether the namespace held the probed rules: `held` and success where it did, why
/// not and failure where it did not.
fn probe(probed: Result<(), String>) -> ExitCode {
    match probed {
        Ok(()) => {
            println!("{}", applying::HELD);
            ExitCode::SUCCESS
        }
        Err(why) => {
            println!("{why}");
            ExitCode::FAILURE
        }
    }
}

/// Print whether the core is reached on the one port `given` names.
fn reach(given: &[String]) -> ExitCode {
    let port = match given {
        [port] => reaching::named(Some(port)),
        _ => reaching::named(None),
    };
    match port {
        Err(why) => refused(&why),
        Ok(port) => {
            let reached =
                hosts().and_then(|file| reaching::reached(&file, port, reaching::PATIENCE));
            println!("{}", reaching::said(&reached));
            ExitCode::from(u8::from(reached.is_err()))
        }
    }
}

/// Become the program `given` names once the network it was started in is held, or say why it
/// was not held in time and start nothing.
fn wait(given: &[String]) -> ExitCode {
    let held = match waiting::named(given) {
        Ok(held) => held,
        Err(why) => return refused(&why),
    };
    let listed = std::path::Path::new(waiting::INTERFACES);
    let listener = match waiting::listening() {
        Ok(listener) => listener,
        Err(why) => {
            eprintln!("fence: not started: {}: {why}", held.program);
            return ExitCode::FAILURE;
        }
    };
    let pace = waiting::Pace {
        patience: waiting::PATIENCE,
        aloud: waiting::ALOUD,
        between: waiting::BETWEEN,
    };
    match waiting::until(
        pace,
        &|| waiting::look(&held, listed),
        &|| waiting::told(&listener),
        &|why| eprintln!("fence: not started yet: {} waits: {why}", held.program),
    ) {
        Ok(false) => {}
        Ok(true) => eprintln!("fence: started: {}", held.program),
        Err(waiting::Unstarted::Ended) => return ExitCode::SUCCESS,
        Err(waiting::Unstarted::Late(why)) => {
            eprintln!(
                "fence: not started: {} waited {} seconds for its network to be held: {why}",
                held.program,
                waiting::PATIENCE.as_secs()
            );
            return ExitCode::FAILURE;
        }
    }
    if let Err(why) = waiting::handed_back(listener) {
        eprintln!("fence: not started: {}: {why}", held.program);
        return ExitCode::FAILURE;
    }
    let why = std::process::Command::new(&held.program)
        .args(&held.arguments)
        .exec();
    eprintln!("fence: {} cannot be started: {why}", held.program);
    ExitCode::FAILURE
}

/// What follows the command.
fn given() -> Vec<String> {
    std::env::args().skip(2).collect()
}

/// Become the guard `given` names with the settings handed over on standard input, what it
/// writes going to this program, left beside it to say what the try came to.
fn trying(given: &[String]) -> ExitCode {
    let tried = match trying::named(given) {
        Ok(tried) => tried,
        Err(why) => return refused(&why),
    };
    let mut handed = Vec::new();
    let settings = std::io::stdin()
        .take(trying::LOGIN_MOST)
        .read_to_end(&mut handed)
        .map_err(|why| format!("what was handed over cannot be read: {why}"))
        .and_then(|_| trying::settings(&handed));
    let settings = match settings {
        Ok(settings) => settings,
        Err(why) => return refused(&why),
    };
    let beside = std::io::pipe().and_then(|(read, write)| {
        std::process::Command::new(std::env::current_exe()?)
            .arg("tried")
            .args(tried.watched.arguments())
            .env_clear()
            .stdin(read)
            .spawn()?;
        Ok((write.try_clone()?, write))
    });
    let (said, complained) = match beside {
        Ok(written) => written,
        Err(why) => {
            eprintln!("fence: nothing can be tried: {why}");
            return ExitCode::FAILURE;
        }
    };
    let why = std::process::Command::new(&tried.program)
        .args(&tried.arguments)
        .envs(settings)
        .stdin(std::process::Stdio::null())
        .stdout(said)
        .stderr(complained)
        .exec();
    eprintln!("fence: {} cannot be started: {why}", tried.program);
    ExitCode::FAILURE
}

/// Print what the try beside the guard this was started for came to, and end the guard.
fn tried(given: &[String]) -> ExitCode {
    let watched = match trying::watched(given) {
        Ok(watched) => watched,
        Err(why) => return refused(&why),
    };
    let heard = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let telling = std::sync::Arc::clone(&heard);
    let refusal = watched.refusal.clone();
    std::thread::spawn(move || {
        trying::read(&mut std::io::stdin().lock(), refusal.as_deref(), &|| {
            telling.store(true, std::sync::atomic::Ordering::Release);
        });
    });
    let listed = std::path::Path::new(waiting::INTERFACES);
    let came_to = trying::came_to(
        (watched.within, trying::BETWEEN),
        &|| waiting::held(listed),
        &|| {
            if watched.addresses.is_empty() {
                trying::carried(listed)
            } else {
                trying::asked(trying::FETCHES, &watched.addresses)
            }
        },
        &|| heard.load(std::sync::atomic::Ordering::Acquire),
    );
    println!("{}", came_to.said());
    if let Err(why) = nix::sys::signal::kill(GUARD, nix::sys::signal::Signal::SIGTERM) {
        eprintln!("fence: the guard could not be told to end: {why}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

/// Print the status the host of the request handed over standard input answers, asked once the
/// network is held as `given` says, or why it answered none in time.
fn present(given: &[String]) -> ExitCode {
    let mut handed = Vec::new();
    let asked = presenting::standing(given).and_then(|standing| {
        std::io::stdin()
            .take(trying::LOGIN_MOST)
            .read_to_end(&mut handed)
            .map_err(|why| format!("what was handed over cannot be read: {why}"))?;
        Ok((standing, presenting::asked(trying::settings(&handed)?)?))
    });
    let (standing, asked) = match asked {
        Ok(asked) => asked,
        Err(why) => return refused(&why),
    };
    let (tell, told) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let answered = held_as(standing)
            .and_then(|()| presenting::answered(&asked, std::path::Path::new(presenting::ROOTS)));
        tell.send(answered)
    });
    let answered = told
        .recv_timeout(presenting::TRIED_WITHIN)
        .unwrap_or_else(|_| {
            Err(format!(
                "nothing was answered within {} seconds",
                presenting::TRIED_WITHIN.as_secs()
            ))
        });
    println!("{}", presenting::said(&answered));
    ExitCode::from(u8::from(answered.is_err()))
}

/// Have the network held as `standing` says before anything is asked from it.
fn held_as(standing: presenting::Standing) -> Result<(), String> {
    match standing {
        presenting::Standing::Open => Ok(()),
        presenting::Standing::Guarded => waiting::held(std::path::Path::new(waiting::INTERFACES)),
        presenting::Standing::Refusing => {
            let addresses = handed(rules::HOST_ADDRESSES)
                .and_then(|said| rules::host_addresses(said.as_deref()))?;
            applying::applied(
                &applying::NFT,
                rules::TABLE,
                &rules::ruleset(rules::TABLE, &addresses, None),
                applying::Held::Refusing,
            )
        }
    }
}

/// The guard a try is beside: the first process of its container.
const GUARD: nix::unistd::Pid = nix::unistd::Pid::from_raw(1);

/// Say whether the rules of this network refuse the engine's own resolver.
fn resolver() -> ExitCode {
    match waiting::resolver() {
        Ok(()) => {
            println!("{}", waiting::REFUSED);
            ExitCode::SUCCESS
        }
        Err(why) => {
            println!("open: {why}");
            ExitCode::FAILURE
        }
    }
}

/// Put the rules refusing every private address in place, then hold the namespace.
fn fence() -> ExitCode {
    let addresses =
        handed(rules::HOST_ADDRESSES).and_then(|said| rules::host_addresses(said.as_deref()));
    match addresses.and_then(|addresses| Ok((addresses, core()?))) {
        Ok((addresses, core)) => holding(
            &rules::ruleset(rules::TABLE, &addresses, core.held()),
            applying::Held::Refusing,
            "the namespace refuses every private address",
            &core,
        ),
        Err(why) => refused(&why),
    }
}

/// Put the rules passing only what is inside the stack's networks in place, then hold the
/// namespace. Where it is asked to report its refusals, it listens for them before the
/// rules go in, holds the let-through and drops the discovery it is handed, answers the
/// names beneath each suffix of the let-through itself, and ends where the log stops.
fn held_inside() -> ExitCode {
    let addresses =
        handed(rules::HOST_ADDRESSES).and_then(|said| rules::host_addresses(said.as_deref()));
    let networks = handed(rules::NETWORKS).and_then(|said| rules::networks(said.as_deref()));
    let names = handed(names::NAMES).and_then(|said| names::names(said.as_deref()));
    let reported = handed(refusals::REPORTED).and_then(|said| refusals::reported(said.as_deref()));
    let through = handed(passes::PASSES).and_then(|said| passes::passes(said.as_deref(), &hosts));
    let dropped =
        handed(discovery::DISCOVERY).and_then(|said| discovery::discovery(said.as_deref()));
    let settled = addresses.and_then(|addresses| {
        let reported = reported?;
        Ok((
            addresses,
            networks?,
            names?,
            passes::held(reported, through?)?,
            discovery::held(reported, dropped?)?,
            core()?,
        ))
    });
    let (addresses, networks, names, through, dropped, core) = match settled {
        Ok(settled) => settled,
        Err(why) => return refused(&why),
    };
    let listener = match through.as_ref().map(|_| refusals::listening()).transpose() {
        Ok(listener) => listener,
        Err(why) => {
            eprintln!("fence: {why}");
            return ExitCode::FAILURE;
        }
    };
    let (held, said) = if through.is_some() {
        (
            applying::Held::Reported,
            "fence: the namespace reaches nothing outside the stack's networks but its \
             let-through, drops the discovery it was handed, resolves only the stack's names \
             and the let-through's suffixes, and reports what it refuses",
        )
    } else {
        (
            applying::Held::Inside,
            "fence: the namespace reaches nothing outside the stack's networks, and \
             resolves only the stack's names",
        )
    };
    let reporting = through.as_ref().map(|through| rules::Reported {
        passes: &through.passes,
        discovery: &dropped,
    });
    if let Err(why) = applying::applied(
        &applying::NFT,
        rules::TABLE,
        &rules::within(rules::TABLE, &networks, &addresses, reporting, core.held()),
        held,
    ) {
        eprintln!("fence: {why}");
        return ExitCode::FAILURE;
    }
    if let Some(listener) = listener {
        std::thread::spawn(move || {
            let why = refusals::reporting(&mut &listener, &mut resolving::written);
            eprintln!("fence: {why}");
            std::process::exit(1);
        });
    }
    eprintln!("{said}");
    opened(&core);
    let beneath = through
        .as_ref()
        .map(|through| through.beneath.clone())
        .unwrap_or_default();
    let report = through.map(|through| {
        std::sync::Arc::new(resolving::Reporting {
            write: resolving::written,
            unreported: through.names,
        })
    });
    let askable = names::Askable { names, beneath };
    let Err(why) = resolving::answering(resolving::ANSWERING, askable, &report);
    eprintln!("fence: cannot answer on {}: {why}", resolving::ANSWERING);
    ExitCode::FAILURE
}

/// What the namespace's hosts file holds.
///
/// # Errors
///
/// Why it cannot be read.
fn hosts() -> Result<String, String> {
    std::fs::read_to_string(passes::HOSTS)
        .map_err(|why| format!("{} cannot be read: {why}", passes::HOSTS))
}

/// What the fence opens to the core, as it is handed.
///
/// # Errors
///
/// Where what it is handed cannot be read.
fn core() -> Result<opening::Opening, String> {
    opening::opening(handed(opening::CORE)?.as_deref(), &hosts)
}

/// Say what of the core is let through, where any was asked for.
fn opened(core: &opening::Opening) {
    if let Some(said) = core.said() {
        eprintln!("fence: {said}");
    }
}

/// What the setting `name` holds, where it is set.
///
/// # Errors
///
/// Where it is set to what is not text.
fn handed(name: &str) -> Result<Option<String>, String> {
    match std::env::var(name) {
        Ok(said) => Ok(Some(said)),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => Err(format!("{name} is not text")),
    }
}

/// Say why the fence does not start, and end with the exit of a fence handed what it
/// cannot read.
fn refused(why: &str) -> ExitCode {
    eprintln!("fence: {why}");
    ExitCode::from(2)
}

/// Put `ruleset` in place as `held` holds it, say `said` once it is and what of `core` it
/// lets through, and hold the namespace.
fn holding(ruleset: &str, held: applying::Held, said: &str, core: &opening::Opening) -> ExitCode {
    if let Err(why) = applying::applied(&applying::NFT, rules::TABLE, ruleset, held) {
        eprintln!("fence: {why}");
        return ExitCode::FAILURE;
    }
    eprintln!("fence: {said}");
    opened(core);
    loop {
        std::thread::park();
    }
}

/// What `program` wrote, where it ran and succeeded.
fn listed(program: &[&str]) -> Result<String, String> {
    let (name, args) = program.split_first().ok_or("no program was named")?;
    let output = std::process::Command::new(name)
        .args(args)
        .output()
        .map_err(|why| why.to_string())?;
    if !output.status.success() {
        return Err(format!("it exited {}", output.status));
    }
    String::from_utf8(output.stdout).map_err(|_| "it wrote what is not text".to_owned())
}
