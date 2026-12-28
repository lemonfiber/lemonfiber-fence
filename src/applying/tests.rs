use std::cell::RefCell;

use super::{
    applied, holding, holding_any, probed, probed_reported, Held, Installed, Nft, Ran, PROBED_CORE,
};
use crate::rules::{ruleset, PROBE, TABLE};

/// An `nft` answering each call with the next of `answers`, and recording what it was
/// asked.
struct Fake {
    answers: RefCell<Vec<Result<Ran, String>>>,
    asked: RefCell<Vec<(Vec<String>, String)>>,
}

impl Fake {
    fn answering(answers: Vec<Result<Ran, String>>) -> Self {
        Self {
            answers: RefCell::new(answers.into_iter().rev().collect()),
            asked: RefCell::new(Vec::new()),
        }
    }
}

impl Nft for Fake {
    fn run(&self, args: &[&str], input: &str) -> Result<Ran, String> {
        self.asked.borrow_mut().push((
            args.iter().map(|one| (*one).to_owned()).collect(),
            input.to_owned(),
        ));
        self.answers
            .borrow_mut()
            .pop()
            .unwrap_or_else(|| Err("asked once too often".to_owned()))
    }
}

fn ran(succeeded: bool, stdout: &str, stderr: &str) -> Ran {
    Ran {
        succeeded,
        stdout: stdout.to_owned(),
        stderr: stderr.to_owned(),
    }
}

/// The table as the kernel lists it once the ruleset is in force.
const LISTED: &str = "table inet lemonfiber_fence {
\tset refused_v4 {
\t}
\tset refused_v6 {
\t}
\tchain output {
\t\tip daddr @refused_v4 reject with icmp port-unreachable
\t\tip6 daddr @refused_v6 reject with icmpv6 port-unreachable
\t}
}";

#[test]
fn a_ruleset_is_handed_to_nft_and_read_back_before_it_counts() {
    let nft = Fake::answering(vec![Ok(ran(true, "", "")), Ok(ran(true, LISTED, ""))]);

    assert_eq!(applied(&nft, TABLE, "the rules", Held::Refusing), Ok(()));
    let asked = nft.asked.borrow();
    assert_eq!(
        asked.first(),
        Some(&(
            vec!["-f".to_owned(), "-".to_owned()],
            "the rules".to_owned()
        ))
    );
    assert_eq!(
        asked.get(1).map(|(args, _)| args.join(" ")),
        Some("list table inet lemonfiber_fence".to_owned())
    );
}

#[test]
fn a_ruleset_nft_refused_or_could_not_be_handed_is_not_in_force() {
    let refused = Fake::answering(vec![Ok(ran(false, "", "Error: syntax error\n"))]);
    assert_eq!(
        applied(&refused, TABLE, "x", Held::Refusing),
        Err("nft refused the ruleset: Error: syntax error".to_owned())
    );
    let missing = Fake::answering(vec![Err("nft could not be started: gone".to_owned())]);
    assert_eq!(
        applied(&missing, TABLE, "x", Held::Refusing),
        Err("nft could not be started: gone".to_owned())
    );
}

#[test]
fn a_table_the_kernel_does_not_list_is_not_in_force() {
    let gone = Fake::answering(vec![Ok(ran(false, "", "No such file or directory\n"))]);
    assert_eq!(
        holding(&gone, TABLE, Held::Refusing),
        Err("the table lemonfiber_fence is not in force: No such file or directory".to_owned())
    );
    let emptied = Fake::answering(vec![Ok(ran(true, "table inet lemonfiber_fence {\n}", ""))]);
    assert!(holding(&emptied, TABLE, Held::Refusing).is_err());
    for missing in [
        "set refused_v4",
        "set refused_v6",
        "chain output",
        "ip daddr @refused_v4 reject",
        "ip6 daddr @refused_v6 reject",
    ] {
        let without = LISTED.replace(missing, "");
        let held = Fake::answering(vec![Ok(ran(true, &without, ""))]);
        assert!(
            holding(&held, TABLE, Held::Refusing).is_err_and(|why| why.contains(missing)),
            "a table without {missing} is in force"
        );
    }
    let accepted_then_lost = Fake::answering(vec![Ok(ran(true, "", "")), Ok(ran(false, "", ""))]);
    assert!(applied(&accepted_then_lost, TABLE, "x", Held::Refusing).is_err());
}

/// Asking whether a namespace can hold the rules puts the fence's own ruleset in place
/// under a table of its own, reads it back, and takes it away again.
#[test]
fn the_probe_installs_the_fences_rules_reads_them_back_and_takes_them_away() {
    let nft = Fake::answering(vec![
        Ok(ran(true, "", "")),
        Ok(ran(true, LISTED, "")),
        Ok(ran(true, "", "")),
    ]);

    assert_eq!(probed(&nft), Ok(()));
    let asked = nft.asked.borrow();
    let args: Vec<String> = asked.iter().map(|(args, _)| args.join(" ")).collect();
    assert_eq!(
        args,
        [
            "-f -".to_owned(),
            format!("list table inet {PROBE}"),
            format!("delete table inet {PROBE}"),
        ]
    );
    assert_eq!(
        asked.first().map(|(_, input)| input.clone()),
        Some(ruleset(PROBE, &[], Some(PROBED_CORE)))
    );
}

/// A namespace whose kernel refuses the rules, does not list what it accepted, or keeps
/// the table once asked to take it away, cannot hold a fence, and says why.
#[test]
fn a_namespace_that_cannot_hold_the_rules_says_why() {
    let refused = Fake::answering(vec![Ok(ran(
        false,
        "",
        "Error: Could not process rule: Operation not permitted\n",
    ))]);
    assert_eq!(
        probed(&refused),
        Err(
            "nft refused the ruleset: Error: Could not process rule: Operation not permitted"
                .to_owned()
        )
    );
    let unlisted = Fake::answering(vec![Ok(ran(true, "", "")), Ok(ran(false, "", "gone\n"))]);
    assert_eq!(
        probed(&unlisted),
        Err(format!("the table {PROBE} is not in force: gone"))
    );
    let kept = Fake::answering(vec![
        Ok(ran(true, "", "")),
        Ok(ran(true, LISTED, "")),
        Ok(ran(false, "", "Error: busy\n")),
    ]);
    assert_eq!(
        probed(&kept),
        Err(format!(
            "the table {PROBE} could not be taken away again: Error: busy"
        ))
    );
    let untaken = Fake::answering(vec![
        Ok(ran(true, "", "")),
        Ok(ran(true, LISTED, "")),
        Err("nft could not be run: gone".to_owned()),
    ]);
    assert_eq!(
        probed(&untaken),
        Err("nft could not be run: gone".to_owned())
    );
    let missing = Fake::answering(vec![Err("nft could not be run: gone".to_owned())]);
    assert_eq!(
        probed(&missing),
        Err("nft could not be run: gone".to_owned())
    );
}

#[test]
fn a_program_is_handed_its_input_and_answered_with_what_it_printed() {
    let shell = Installed { program: "sh" };
    assert_eq!(
        shell.run(&["-c", "cat; echo said >&2; exit 3"], "the rules"),
        Ok(ran(false, "the rules", "said\n"))
    );
    let absent = Installed {
        program: "lemonfiber-fence-no-such-program",
    };
    assert!(absent
        .run(&[], "")
        .is_err_and(|why| why.starts_with("lemonfiber-fence-no-such-program could not be run:")));
}

/// A fence holding its service inside the stack is in force only while the kernel lists
/// every set and rule of that ruleset, and the other ruleset's do not stand in for them.
#[test]
fn a_table_holding_a_service_inside_the_stack_is_in_force_only_with_its_own_rules() {
    let inside = [
        "set inside_v4",
        "set inside_v6",
        "set barred_v4",
        "set barred_v6",
        "chain output",
        "ip daddr @barred_v4 reject",
        "ip6 daddr @barred_v6 reject",
        "ip daddr @inside_v4 accept",
        "ip6 daddr @inside_v6 accept",
        "chain resolving",
        "udp dport 53 redirect to :53530",
        "tcp dport 53 redirect to :53530",
    ];
    let listed = inside.join("\n");
    let held = Fake::answering(vec![Ok(ran(true, &listed, ""))]);
    assert_eq!(holding(&held, TABLE, Held::Inside), Ok(()));
    let refusing = Fake::answering(vec![Ok(ran(true, LISTED, ""))]);
    assert!(holding(&refusing, TABLE, Held::Inside).is_err());
    for missing in inside {
        let without = listed.replace(missing, "");
        let held = Fake::answering(vec![Ok(ran(true, &without, ""))]);
        assert!(
            holding(&held, TABLE, Held::Inside).is_err_and(|why| why.contains(missing)),
            "a table without {missing} is in force"
        );
    }
}

/// The health check holds one of the rulesets whole to be in force, so one image answers
/// for a fenced service, a service held inside the stack and one reporting its refusals,
/// and a table holding parts of each is not in force.
#[test]
fn health_holds_one_ruleset_whole() {
    let refusing = Fake::answering(vec![Ok(ran(true, LISTED, ""))]);
    assert_eq!(holding_any(&refusing, TABLE), Ok(()));
    let inside = Fake::answering(vec![Ok(ran(
        true,
        "set inside_v4 set inside_v6 set barred_v4 set barred_v6 chain output \
         ip daddr @barred_v4 reject ip6 daddr @barred_v6 reject ip daddr @inside_v4 accept \
         ip6 daddr @inside_v6 accept chain resolving udp dport 53 redirect to :53530 \
         tcp dport 53 redirect to :53530",
        "",
    ))]);
    assert_eq!(holding_any(&inside, TABLE), Ok(()));
    let halves = Fake::answering(vec![Ok(ran(
        true,
        "set refused_v4 set inside_v4 chain output",
        "",
    ))]);
    assert_eq!(
        holding_any(&halves, TABLE),
        Err(
            "the table lemonfiber_fence holds no ruleset whole: it lacks set refused_v6 to \
             refuse every private address, set inside_v6 to hold its service inside the stack, \
             and set inside_v6 to report what it refuses there"
                .to_owned()
        )
    );
    let reported = Fake::answering(vec![Ok(ran(true, REPORTED, ""))]);
    assert_eq!(holding_any(&reported, TABLE), Ok(()));
    let gone = Fake::answering(vec![Ok(ran(false, "", "No such file or directory\n"))]);
    assert!(holding_any(&gone, TABLE).is_err());
}

/// The table as the kernel lists it once the ruleset holding a service inside the stack
/// and reporting its refusals is in force, read from `nft list table` after `nft -f` took
/// that ruleset, less its neighbour discovery rule.
const REPORTED: &str = "table inet lemonfiber_fence {
\tset inside_v4 {
\t\ttype ipv4_addr
\t\tflags interval
\t\tauto-merge
\t\telements = { 172.30.7.0/24 }
\t}

\tset inside_v6 {
\t\ttype ipv6_addr
\t\tflags interval
\t\tauto-merge
\t}

\tset barred_v4 {
\t\ttype ipv4_addr
\t\tflags interval
\t\tauto-merge
\t\telements = { 172.30.7.0/31, 172.30.7.255,
\t\t\t     203.0.113.9 }
\t}

\tset barred_v6 {
\t\ttype ipv6_addr
\t\tflags interval
\t\tauto-merge
\t}

\tset passes_v4 {
\t\ttype ipv4_addr . inet_service
\t\telements = { 0.250.250.254 . 41234,
\t\t\t     172.17.0.1 . 8080 }
\t}

\tset passes_v6 {
\t\ttype ipv6_addr . inet_service
\t}

\tset discovery_udp {
\t\ttype ipv4_addr . inet_service
\t\telements = { 239.255.255.250 . 1900 }
\t}

\tset discovery_igmp {
\t\ttype ipv4_addr
\t\tflags interval
\t\tauto-merge
\t\telements = { 224.0.0.22 }
\t}

\tchain output {
\t\ttype filter hook output priority filter; policy accept;
\t\tmeta mark 0x00004c46 ct mark set meta mark
\t\tip daddr 127.0.0.11 ct direction original meta mark != 0x00004c46 goto refused
\t\tip daddr 127.0.0.11 ct direction original ct mark != 0x00004c46 goto refused
\t\tct state established,related accept
\t\toif \"lo\" ip daddr != 127.0.0.11 accept
\t\toif \"lo\" meta nfproto ipv6 accept
\t\tmeta mark 0x00004c46 ct mark 0x00004c46 ip daddr 127.0.0.11 meta l4proto { tcp, udp } ct original proto-dst 53 accept
\t\tfib daddr type unicast ip daddr . tcp dport @passes_v4 accept
\t\tfib daddr type unicast ip6 daddr . tcp dport @passes_v6 accept
\t\tip daddr . udp dport @discovery_udp drop
\t\tip protocol igmp ip daddr @discovery_igmp drop
\t\tip daddr @barred_v4 goto refused
\t\tip6 daddr @barred_v6 goto refused
\t\tfib daddr type { broadcast, anycast, multicast } goto refused
\t\tip daddr @inside_v4 accept
\t\tip6 daddr @inside_v6 accept
\t\tgoto refused
\t}

\tchain refused {
\t\tct state new log group 19526 snaplen 128 queue-threshold 1
\t\treject
\t}

\tchain resolving {
\t\ttype nat hook output priority mangle - 10; policy accept;
\t\tmeta mark != 0x00004c46 ip daddr 127.0.0.11 udp dport 53 redirect to :53530
\t\tmeta mark != 0x00004c46 ip daddr 127.0.0.11 tcp dport 53 redirect to :53530
\t}

\tchain carrying {
\t\ttype nat hook output priority mangle - 10; policy accept;
\t\tip daddr 0.250.250.254 tcp dport 443 dnat ip to 0.250.250.254:41234
\t}
}";

/// A fence reporting its refusals is in force only while the kernel lists every set, rule
/// and chain of that ruleset: the let-through, the discovery dropped, the log and the
/// carrying chain among them.
#[test]
fn a_table_reporting_its_refusals_is_in_force_only_with_its_own_rules() {
    let held = Fake::answering(vec![Ok(ran(true, REPORTED, ""))]);
    assert_eq!(holding(&held, TABLE, Held::Reported), Ok(()));
    for missing in [
        "set passes_v4",
        "fib daddr type unicast ip6 daddr . tcp dport @passes_v6 accept",
        "set discovery_udp",
        "set discovery_igmp",
        "ip daddr . udp dport @discovery_udp drop",
        "ip protocol igmp ip daddr @discovery_igmp drop",
        "ip daddr @barred_v4 goto refused",
        "chain refused",
        "ct state new log group 19526",
        "chain carrying",
        "udp dport 53 redirect to :53530",
    ] {
        let without = REPORTED.replace(missing, "");
        let held = Fake::answering(vec![Ok(ran(true, &without, ""))]);
        assert!(
            holding(&held, TABLE, Held::Reported).is_err_and(|why| why.contains(missing)),
            "a table without {missing} is in force"
        );
    }
    let inside = Fake::answering(vec![Ok(ran(true, REPORTED, ""))]);
    assert!(holding(&inside, TABLE, Held::Inside).is_err());
}

/// The reported probe binds a listener first, then installs the ruleset reporting its
/// refusals, with a let-through passing one port and carrying another and discovery of each
/// kind dropped, under the probe's own table, reads it back and takes it away again.
#[test]
fn the_reported_probe_listens_installs_the_reporting_rules_and_takes_them_away() {
    let nft = Fake::answering(vec![
        Ok(ran(true, "", "")),
        Ok(ran(true, REPORTED, "")),
        Ok(ran(true, "", "")),
    ]);
    assert_eq!(probed_reported(&nft, &|| Ok(())), Ok(()));
    let asked = nft.asked.borrow();
    let installed = asked
        .first()
        .map(|(_, input)| input.clone())
        .unwrap_or_default();
    assert!(
        installed.starts_with(&format!("table inet {PROBE}\n")),
        "{installed}"
    );
    assert!(installed.contains("10.0.1.1 . 1"), "{installed}");
    assert!(installed.contains("fd00::1 . 3"), "{installed}");
    assert!(
        installed.contains("ip6 daddr fd00::1 tcp dport 2 dnat ip6 to [fd00::1]:3"),
        "{installed}"
    );
    assert!(installed.contains("log group 19526"), "{installed}");
    assert!(
        installed.contains("elements = { 239.255.255.250 . 1900 }"),
        "{installed}"
    );
    assert!(
        installed.contains("elements = { 224.0.0.22 }"),
        "{installed}"
    );
    assert_eq!(
        asked.get(2).map(|(args, _)| args.join(" ")),
        Some(format!("delete table inet {PROBE}"))
    );
}

/// A namespace where the refusal log cannot listen, or that cannot hold the reporting
/// rules, cannot hold a fence reporting its refusals, and says why, installing nothing
/// where it cannot listen.
#[test]
fn a_namespace_that_cannot_report_its_refusals_says_why() {
    let untouched = Fake::answering(vec![]);
    assert_eq!(
        probed_reported(&untouched, &|| Err(
            "the refusal log cannot listen: no".to_owned()
        )),
        Err("the refusal log cannot listen: no".to_owned())
    );
    assert!(untouched.asked.borrow().is_empty());
    let refused = Fake::answering(vec![Ok(ran(
        false,
        "",
        "Error: No such file or directory\n",
    ))]);
    assert_eq!(
        probed_reported(&refused, &|| Ok(())),
        Err("nft refused the ruleset: Error: No such file or directory".to_owned())
    );
}
