use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use super::{judged, names, Askable, Asked, Passed, Verdict};

/// The id every query passed on is drawn as in these tests, unlike any the tests ask under.
const DRAWN: u16 = 0x5a5a;

/// A query with the id `id` and the first flag byte `flags`, asking for `name` with the
/// type and class `typed`.
fn query(id: u16, flags: u8, name: &str, typed: [u8; 4]) -> Vec<u8> {
    let mut message = id.to_be_bytes().to_vec();
    message.extend_from_slice(&[flags, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    for label in name.split('.') {
        message.push(u8::try_from(label.len()).unwrap_or(u8::MAX));
        message.extend_from_slice(label.as_bytes());
    }
    message.push(0);
    message.extend_from_slice(&typed);
    message
}

/// A query with the id `0x1234` asking recursively for the IPv4 address of `name`.
fn asking(name: &str) -> Vec<u8> {
    query(0x1234, 0x01, name, [0, 1, 0, 1])
}

/// `query` as the fence passes it on, under [`DRAWN`].
fn forwarded(name: &str) -> Vec<u8> {
    query(DRAWN, 0x01, name, [0, 1, 0, 1])
}

fn stack() -> Askable {
    askable("sonarr, Radarr.\nprowlarr")
}

/// What a question may ask for where the fence is handed the names `said` and no suffix.
fn askable(said: &str) -> Askable {
    Askable {
        names: names(Some(said)).unwrap_or_default(),
        beneath: BTreeMap::new(),
    }
}

fn judging(message: &[u8]) -> Verdict {
    judged(message, &stack(), &mut || Some(DRAWN))
}

/// The query `verdict` passes on, or nothing where it refuses or drops the question.
fn passed(verdict: Verdict) -> Option<Passed> {
    match verdict {
        Verdict::Passed(passed) => Some(passed),
        Verdict::Refused(..) | Verdict::Answered(_) | Verdict::Dropped => None,
    }
}

/// The refusal `verdict` answers with, or nothing where it passes or drops the question.
fn refusal(verdict: Verdict) -> Option<Vec<u8>> {
    match verdict {
        Verdict::Refused(answer, _) => Some(answer),
        Verdict::Passed(_) | Verdict::Answered(_) | Verdict::Dropped => None,
    }
}

/// `message` with its byte at `at` changed by `change`.
fn altered(mut message: Vec<u8>, at: usize, change: impl Fn(u8) -> u8) -> Vec<u8> {
    if let Some(byte) = message.get_mut(at) {
        *byte = change(*byte);
    }
    message
}

/// `query` as a resolver answers it: marked an answer, recursion available, one address
/// record pointing back at the question's name.
fn resolved(query: &[u8]) -> Vec<u8> {
    let mut answer = altered(altered(query.to_vec(), 2, |flags| flags | 0x80), 3, |_| {
        0x80
    });
    answer = altered(answer, 7, |_| 1);
    answer.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 172, 18, 0, 5]);
    answer
}

#[test]
fn names_are_read_past_commas_whitespace_case_and_a_trailing_dot() {
    assert_eq!(
        stack().names,
        BTreeSet::from([
            "sonarr".to_owned(),
            "radarr".to_owned(),
            "prowlarr".to_owned()
        ])
    );
    assert_eq!(
        names(None),
        Err(
            "LEMONFIBER_FENCE_NAMES is not set, so the names of the stack's services are not known"
                .to_owned()
        )
    );
}

#[test]
fn a_question_for_a_stack_service_is_passed_on_lowercased_whatever_its_case() {
    let sonarr = passed(judging(&asking("sonarr")));
    assert_eq!(sonarr.map(|one| one.query), Some(forwarded("sonarr")));
    let mixed = passed(judging(&asking("RaDaRR")));
    assert_eq!(mixed.map(|one| one.query), Some(forwarded("radarr")));
    let ipv6 = passed(judging(&query(0x1234, 0x01, "Sonarr", [0, 28, 0, 1])));
    assert_eq!(
        ipv6.map(|one| one.query),
        Some(query(DRAWN, 0x01, "sonarr", [0, 28, 0, 1]))
    );
}

#[test]
fn an_answer_is_given_back_under_the_id_and_question_asked() {
    let asked = asking("RaDaRR");
    let passing = passed(judging(&asked));
    assert!(passing.is_some(), "a stack name is passed on");
    let Some(passing) = passing else {
        return;
    };
    let given = passing.answered(&resolved(&passing.query));
    assert_eq!(given, Some(resolved(&asked)));
    assert_eq!(passing.answered(&passing.query), None, "not an answer");
    let other = altered(resolved(&passing.query), 1, |id| id ^ 1);
    assert_eq!(passing.answered(&other), None, "another id");
    let elsewhere = resolved(&forwarded("sonarr"));
    assert_eq!(passing.answered(&elsewhere), None, "another question");
    let cut = resolved(&passing.query);
    assert_eq!(passing.answered(cut.get(..14).unwrap_or_default()), None);
}

/// A generator of ids from a fixed seed, so the run is the same each time.
fn seeded(mut state: u32) -> impl FnMut() -> Option<u16> {
    move || {
        state ^= state << 13;
        state ^= state >> 17;
        state ^= state << 5;
        u16::try_from(state >> 16).ok()
    }
}

#[test]
fn the_id_passed_on_is_never_the_one_asked_under_and_is_mapped_back() {
    let mut draw = seeded(0x9e37_79b9);
    for asker in (0..=u16::MAX).step_by(97) {
        let asked = query(asker, 0x01, "prowlarr", [0, 1, 0, 1]);
        let passing = passed(judged(&asked, &stack(), &mut draw));
        assert!(passing.is_some(), "a stack name is passed on");
        let Some(passing) = passing else {
            return;
        };
        assert_ne!(passing.query.get(..2), asked.get(..2));
        let given = passing.answered(&resolved(&passing.query));
        assert_eq!(given, Some(resolved(&asked)));
    }
    let mut draws = [Some(0x1234), Some(0x4321)].into_iter();
    let redrawn = passed(judged(&asking("sonarr"), &stack(), &mut || {
        draws.next().flatten()
    }));
    assert_eq!(
        redrawn.and_then(|one| one.query.get(..2).map(<[u8]>::to_vec)),
        Some(vec![0x43, 0x21])
    );
    let failed = refusal(judged(&asking("sonarr"), &stack(), &mut || None));
    assert_eq!(failed.and_then(|answer| answer.get(3).copied()), Some(2));
    let same = refusal(judged(&asking("sonarr"), &stack(), &mut || Some(0x1234)));
    assert_eq!(same.and_then(|answer| answer.get(3).copied()), Some(2));
}

#[test]
fn only_the_recursion_flag_rides_on() {
    let flagged = altered(query(0x1234, 0x07, "sonarr", [0, 1, 0, 1]), 3, |_| 0x70);
    let passing = passed(judging(&flagged));
    assert_eq!(passing.map(|one| one.query), Some(forwarded("sonarr")));
    let unrecursed = passed(judging(&query(0x1234, 0x00, "sonarr", [0, 1, 0, 1])));
    assert_eq!(
        unrecursed.map(|one| one.query),
        Some(query(DRAWN, 0x00, "sonarr", [0, 1, 0, 1]))
    );
}

#[test]
fn a_question_for_anything_but_an_internet_address_is_refused() {
    for typed in [
        [0, 16, 0, 1],
        [0, 255, 0, 1],
        [0, 1, 0, 3],
        [0, 1, 0, 255],
        [1, 1, 0, 1],
    ] {
        let asked = query(0x1234, 0x01, "sonarr", typed);
        let answer = refusal(judging(&asked)).unwrap_or_default();
        assert_eq!(answer.get(..4), Some([0x12, 0x34, 0x81, 0x05].as_slice()));
        assert_eq!(answer.get(12..), asked.get(12..));
    }
}

#[test]
fn a_question_for_any_other_name_is_refused_and_never_passed_on() {
    let asked = asking("leaked-bits.example.com");
    let answer = refusal(judging(&asked)).unwrap_or_default();
    assert_eq!(answer.get(..4), Some([0x12, 0x34, 0x81, 0x05].as_slice()));
    assert_eq!(answer.get(4..12), Some([0, 1, 0, 0, 0, 0, 0, 0].as_slice()));
    assert_eq!(answer.get(12..), asked.get(12..));
    assert!(refusal(judging(&asking("sonarr.example.com"))).is_some());
}

#[test]
fn a_message_that_is_not_one_plain_question_is_refused_or_dropped() {
    let two = altered(asking("sonarr"), 5, |_| 2);
    assert_eq!(
        refusal(judging(&two)).and_then(|answer| answer.get(5).copied()),
        Some(0)
    );
    let notify = altered(asking("sonarr"), 2, |_| 0x20);
    assert!(refusal(judging(&notify)).is_some());
    let compressed = altered(asking("sonarr"), 12, |_| 0xc0);
    assert!(refusal(judging(&compressed)).is_some());
    let answer = altered(asking("sonarr"), 2, |flags| flags | 0x80);
    assert_eq!(judging(&answer), Verdict::Dropped);
    assert_eq!(judging(&[0x12, 0x34]), Verdict::Dropped);
    let label = "a".repeat(63);
    let long = asking(&[label.as_str(); 5].join("."));
    assert!(refusal(judging(&long)).is_some_and(|answer| answer.get(5) == Some(&0)));
    let oversized = asking(&"b".repeat(64));
    assert!(refusal(judging(&oversized)).is_some());
    let truncated = asking("sonarr");
    let cut = truncated.get(..truncated.len() - 2).unwrap_or_default();
    assert!(refusal(judging(cut)).is_some());
    let dotted = askable("sonarr.lan");
    let one_label = altered(asking("sonarr-lan"), 19, |_| b'.');
    assert!(refusal(judged(&one_label, &dotted, &mut || Some(DRAWN))).is_some());
    assert!(passed(judged(&asking("sonarr.lan"), &dotted, &mut || Some(DRAWN))).is_some());
}

/// Whatever is sent beside the one question, records or bytes, is never passed on: the
/// query passed is rebuilt from the name matched alone.
#[test]
fn only_the_question_read_is_passed_on_whatever_rides_beside_it() {
    let mut additional = altered(asking("sonarr"), 11, |_| 1);
    additional.extend_from_slice(&[0, 0, 16, 0, 1, 0, 0, 0, 60, 0, 4, b'l', b'e', b'a', b'k']);
    let mut trailing = asking("sonarr");
    trailing.extend_from_slice(b"exfiltrated bytes");
    let answering = altered(altered(asking("sonarr"), 7, |_| 3), 9, |_| 2);
    for asked in [additional, trailing, answering] {
        let passing = passed(judging(&asked));
        assert_eq!(passing.map(|one| one.query), Some(forwarded("sonarr")));
    }
}

/// What the refused question asked for, as the refusal log reads it.
fn asked_for(verdict: Verdict) -> Option<Asked> {
    match verdict {
        Verdict::Refused(_, asked) => Some(asked),
        Verdict::Passed(_) | Verdict::Answered(_) | Verdict::Dropped => None,
    }
}

/// A question refused for a name the fence was not handed is reported by that name, one
/// that cannot be read as unreadable, and one for a handed name, of a type not passed on
/// or not passed on at all, is not reported: it asked for nothing outside the stack.
#[test]
fn a_refused_question_says_what_it_asked_for() {
    let outside = asked_for(judging(&asking("API.Radarr.Video")));
    assert_eq!(
        outside,
        Some(Asked::Unhanded("api.radarr.video".to_owned()))
    );
    assert_eq!(
        outside.and_then(|asked| asked.reported()),
        Some("fence: refused question api.radarr.video".to_owned())
    );
    let mut root = asking("sonarr");
    root.truncate(12);
    root.extend_from_slice(&[0, 0, 1, 0, 1]);
    assert_eq!(
        asked_for(judging(&root)).and_then(|asked| asked.reported()),
        Some("fence: refused question .".to_owned())
    );
    let two = altered(asking("sonarr"), 5, |_| 2);
    let unreadable = asked_for(judging(&two));
    assert_eq!(unreadable, Some(Asked::Unreadable));
    assert_eq!(
        unreadable.and_then(|asked| asked.reported()),
        Some("fence: refused question ?".to_owned())
    );
    let typed = asked_for(judging(&query(0x1234, 0x01, "sonarr", [0, 65, 0, 1])));
    assert_eq!(typed, Some(Asked::Handed));
    assert_eq!(typed.and_then(|asked| asked.reported()), None);
    let undrawn = asked_for(judged(&asking("sonarr"), &stack(), &mut || None));
    assert_eq!(undrawn, Some(Asked::Handed));
}

/// The stack's names, and a suffix handed at one IPv4 and one IPv6 address, as a fence
/// standing in for Plex's own names holds them.
fn beneath_plex() -> Askable {
    let addresses = ["0.250.250.254", "fd00::7"]
        .iter()
        .filter_map(|one| one.parse::<IpAddr>().ok())
        .collect::<BTreeSet<_>>();
    Askable {
        beneath: BTreeMap::from([("hash.plex.direct".to_owned(), addresses)]),
        ..stack()
    }
}

/// The answer `verdict` is the fence's own, or nothing where it is not.
fn answered(verdict: Verdict) -> Option<Vec<u8>> {
    match verdict {
        Verdict::Answered(answer) => Some(answer),
        Verdict::Passed(_) | Verdict::Refused(..) | Verdict::Dropped => None,
    }
}

/// A question for the address of a name one label beneath a handed suffix is answered by
/// the fence itself, never passed on: under the id and question asked, as an answer of its
/// own, with each address of the family asked for kept for 60 seconds.
#[test]
fn a_name_beneath_a_handed_suffix_is_answered_by_the_fence_with_its_addresses() {
    let asked = query(0x1234, 0x01, "192-168-1-5.HASH.plex.direct", [0, 1, 0, 1]);
    let answer = answered(judged(&asked, &beneath_plex(), &mut || None)).unwrap_or_default();
    let mut expected = vec![0x12, 0x34, 0x85, 0x00, 0, 1, 0, 1, 0, 0, 0, 0];
    expected.extend_from_slice(asked.get(12..).unwrap_or_default());
    expected.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 0, 250, 250, 254]);
    assert_eq!(answer, expected);

    let six = query(0x1234, 0x00, "host.hash.plex.direct", [0, 28, 0, 1]);
    let answer = answered(judged(&six, &beneath_plex(), &mut || None)).unwrap_or_default();
    assert_eq!(
        answer.get(..8),
        Some([0x12, 0x34, 0x84, 0, 0, 1, 0, 1].as_slice())
    );
    let mut record = vec![0xc0, 12, 0, 28, 0, 1, 0, 0, 0, 60, 0, 16, 0xfd];
    record.extend_from_slice(&[0; 14]);
    record.push(7);
    assert!(answer.ends_with(&record), "{answer:?}");
}

/// A suffix handed with no address of the family asked for answers with none, rather than
/// refusing, so a resolver asking for both families takes the one it is given.
#[test]
fn a_name_beneath_a_suffix_with_no_address_of_its_family_is_answered_with_none() {
    let only_v4 = Askable {
        beneath: BTreeMap::from([(
            "hash.plex.direct".to_owned(),
            BTreeSet::from(["0.250.250.254"
                .parse::<IpAddr>()
                .unwrap_or(IpAddr::from([0; 4]))]),
        )]),
        ..stack()
    };
    let asked = query(0x1234, 0x01, "host.hash.plex.direct", [0, 28, 0, 1]);
    let answer = answered(judged(&asked, &only_v4, &mut || None)).unwrap_or_default();
    let mut expected = vec![0x12, 0x34, 0x85, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
    expected.extend_from_slice(asked.get(12..).unwrap_or_default());
    assert_eq!(answer, expected);
}

/// Beneath a handed suffix only an address is answered: a question of any other type is
/// refused and not reported. A name two labels down, or the suffix itself, is no name the
/// fence was handed, so it is refused and reported.
#[test]
fn beneath_a_suffix_only_one_label_down_and_only_an_address_is_answered() {
    let typed = query(0x1234, 0x01, "host.hash.plex.direct", [0, 65, 0, 1]);
    assert_eq!(
        asked_for(judged(&typed, &beneath_plex(), &mut || None)),
        Some(Asked::Handed)
    );
    for unhanded in [
        "two.labels.hash.plex.direct",
        "hash.plex.direct",
        "plex.direct",
    ] {
        assert_eq!(
            asked_for(judged(&asking(unhanded), &beneath_plex(), &mut || None)),
            Some(Asked::Unhanded(unhanded.to_owned()))
        );
    }
    assert!(
        passed(judged(&asking("sonarr"), &beneath_plex(), &mut || Some(
            DRAWN
        )))
        .is_some()
    );
}
