// KasSigner — Air-gapped offline signing device for Kaspa
// Copyright (C) 2025-2026 KasSigner Project (kassigner@proton.me)
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with this program. If not, see <https://www.gnu.org/licenses/>.

//! A touch that lands before a question can be read answers nothing: "Check
//! this backup?" and "Overwrite?", for a file and for a photo, and ENCRYPT
//! FILE?, which come up after the card's work and not under the finger that
//! asked for them.

use super::*;
use crate::multisig::{create_group, scan_cosigner};
use crate::reopen::{at_home, p4, tick, to_write, PASSWORD, PHOTO, SEED_BACKUP};
use crate::stego::{at_overwrite, at_preview, descriptor_type, hide_backup, meta_card, COLOR};
use crate::taken_names::name_a_backup;
use kassigner_fw::flow::Typing;

const NAME: &[u8; 11] = b"SD0001  KAS";

/// Longer than [`SETTLE_US`]: what the card's work takes, which the flow hears
/// of at the tick after it.
const SLOW_US: u64 = 3 * SETTLE_US;

/// The four questions, each as it comes up, no tick since.
const QUESTIONS: [&str; 4] = [
    "a file's check",
    "a photo's check",
    "a file's overwrite",
    "a photo's overwrite",
];

/// A flow brought to question `i` of [`QUESTIONS`], and its card.
fn comes_up(f: &mut Flow<'_, 6>, i: usize) -> Sd {
    let (sd, asks) = match i {
        0 => {
            let mut sd = card_with(&[]);
            to_write(f, &mut sd);
            run_job(f, &mut sd, Job::Write);
            first_tick(f);
            tick(f, card_done_us(Job::Write, Outcome::Written));
            (sd, State::ReopenAsk)
        }
        1 => {
            let mut sd = card_with(&[(PHOTO, COLOR)]);
            at_preview(f, &mut sd, 0, b"Rocky 2024");
            f.touch(answer(dialog::Target::Accept));
            f.touch(answer(dialog::Target::Cancel));
            hide_backup(f, &mut sd);
            (sd, State::ReopenAsk)
        }
        2 => {
            let mut sd = card_with(&[(NAME, b"one")]);
            name_a_backup(f, &mut sd, b"SD0001", true);
            (sd, State::BackupOverwrite)
        }
        _ => {
            let mut sd = meta_card();
            at_overwrite(f, &mut sd, 0);
            (sd, State::StegoOverwrite)
        }
    };
    assert_eq!(f.state(), asks, "{}", QUESTIONS[i]);
    sd
}

/// Both answers, Back and Home.
fn everywhere() -> [Event<'static>; 4] {
    [
        answer(dialog::Target::Cancel),
        answer(dialog::Target::Accept),
        back_button(),
        home_button(),
    ]
}

/// The question still up, the seed not backed up, nothing asked of the card.
fn unanswered(f: &Flow<'_, 6>, out: &Output, asks: State, what: &str) {
    assert_eq!((f.state(), out.command), (asks, None), "{what}");
    assert!(!in_use_backed(f), "{what}: the mark");
}

/// **A finger already down as a question comes up does not answer it**, on
/// either answer, Back or Home: down before the question was drawn, reported
/// with it or a pass later, and lifted at once or long after. Nor does one that
/// lands in its first half second, counted from when it was drawn and not from
/// before the card's work. One that lands after it does, as before.
#[test]
fn a_finger_down_as_a_question_comes_up_does_not_answer_it() {
    for (i, what) in QUESTIONS.iter().enumerate() {
        let mut m = p4();
        let mut f = at_home(&mut m, true);
        comes_up(&mut f, i);
        let asks = f.state();

        // Reported in the pass that drew the question.
        for at in everywhere() {
            let out = f.touch(at);
            unanswered(&f, &out, asks, what);
        }
        // Reported a pass later, the card's work now on the clock, and up to
        // the last moment.
        for after_us in [SLOW_US, 1, SETTLE_US - 2] {
            tick(&mut f, after_us);
            for at in everywhere() {
                let out = f.touch(at);
                unanswered(&f, &out, asks, what);
            }
        }
        // Down in time, and held past it.
        let (x, y) = point(answer(dialog::Target::Accept));
        f.step(Event::Press { x, y }, &mut Live);
        tick(&mut f, SLOW_US);
        let out = f.step(Event::Tap { x, y }, &mut Live);
        unanswered(&f, &out, asks, what);

        // The next one lands after it.
        let out = f.touch(answer(dialog::Target::Accept));
        match i {
            0 => assert_eq!((f.state(), out.command), (SEED_BACKUP, None)),
            1 => assert_eq!((f.state(), out.command), (State::StegoDone, None)),
            2 => assert_eq!(out.command, Some(Command::Card(Job::Read))),
            _ => assert_eq!(f.state(), State::StegoOldKey { page: 0 }),
        }
        assert_eq!(in_use_backed(&f), i < 2, "{what}");
    }
}

/// **The first tap that counts lands half a second after the question was
/// drawn**, and not a moment before.
#[test]
fn a_question_answers_from_its_half_second_on() {
    for (i, what) in QUESTIONS.iter().enumerate() {
        for (after_us, counts) in [(SETTLE_US - 1, false), (SETTLE_US, true)] {
            let mut m = p4();
            let mut f = at_home(&mut m, true);
            comes_up(&mut f, i);
            let asks = f.state();
            tick(&mut f, SLOW_US);
            tick(&mut f, after_us);
            f.touch(home_button());
            let now = if counts { State::Home } else { asks };
            assert_eq!(f.state(), now, "{what}, after {after_us}");
        }
    }
}

/// **A double tap on the file name's OK overwrites nothing**, where OK and
/// OVERWRITE overlap: the second tap lands on the question the first asked
/// the card for.
#[test]
fn a_double_tap_on_a_file_name_overwrites_nothing() {
    let accept = dialog::zone(SCALE, dialog::Target::Accept).unwrap();
    let ok = keyboard::zone_in(
        SCALE,
        0,
        Typing::FileName.mode(false),
        keyboard::Target::Key(keyboard::Key::Ok),
    )
    .unwrap();
    let (x, y) = (ok.x.max(accept.x), ok.y.max(accept.y));
    assert!(ok.contains(x, y) && accept.contains(x, y));
    let twice = Event::Tap { x, y };

    for card_us in [0, SLOW_US] {
        let mut sd = card_with(&[(NAME, b"one")]);
        let mut m = p4();
        let mut f = at_home(&mut m, true);
        name_a_backup(&mut f, &mut sd, b"SD0001", true);
        read(&mut f);
        f.touch(answer(dialog::Target::Cancel));
        assert_eq!(f.state(), State::BackupName { page: 0 });
        assert_eq!(f.typed().0, "SD0001");
        // Time goes by on the keyboard, and the question comes up again.
        tick(&mut f, SLOW_US);
        let out = f.touch(twice);
        assert_eq!(out.command, Some(Command::Card(Job::Exists)), "OK");
        run_job(&mut f, &mut sd, Job::Exists);
        assert_eq!(f.state(), State::BackupOverwrite);
        tick(&mut f, card_us);
        let out = f.touch(twice);
        unanswered(&f, &out, State::BackupOverwrite, "the second tap");
        assert_eq!(on_card(&mut sd, NAME), b"one");

        read(&mut f);
        let out = f.touch(twice);
        assert_eq!(out.command, Some(Command::Card(Job::Read)), "a third");
    }
}

/// The saves whose ENCRYPT FILE? No writes the file plain, with the name each
/// offers first.
const PLAIN: [(&str, &[u8], &[u8; 11]); 3] = [
    ("a kpub", b"KP0001", b"KP0001  TXT"),
    ("a signed transaction", b"TX0001", b"TX0001  KSP"),
    ("a descriptor", b"MD0001", b"MD0001  TXT"),
];

/// Save `i` of [`PLAIN`] from its own screens, its name on the keyboard.
fn naming(f: &mut Flow<'_, 6>, sd: &mut Sd, i: usize) {
    match i {
        0 => {
            watch_only(f, 1);
        }
        1 => {
            f.step(scan(), &mut Live);
            let Screen::Page { pages, .. } = deliver(f, &ours()).screen else {
                panic!("no review: {:?}", f.state());
            };
            for _ in 1..pages {
                arrow(f, RIGHT);
            }
            confirmed(f);
            f.step(reply_card(Card::Wallet), &mut Live);
            if f.state() == State::ReplyMode {
                f.touch(answer(dialog::Target::Cancel));
            }
            while f.state() != State::ReplyDone {
                f.step(LEFT, &mut Live);
            }
            f.touch(answer(dialog::Target::Cancel));
        }
        _ => {
            create_group(f, 2, 3);
            for kpub in [ZOO12_KPUB45, ABANDON24_KPUB45, ABANDON12_KPUB45] {
                scan_cosigner(f, kpub.as_bytes());
            }
            let out = f.step(item(&menu::MULTISIG, 2), &mut Live);
            settled(f, out);
            f.touch(answer(dialog::Target::Cancel));
        }
    }
    run_job(f, sd, Job::NextName);
    assert_eq!(f.state(), State::BackupName { page: 0 }, "{}", PLAIN[i].0);
}

/// ENCRYPT FILE? just up, a second tap at `twice` lands on it, at once and once
/// the card's work is on the clock, and the other places too: it stays, and
/// nothing is asked of the card. After its half second `twice` answers.
fn stays_then_answers(f: &mut Flow<'_, 6>, twice: Event<'static>, what: &str) -> Output {
    let asks = State::KpubEncrypt;
    assert_eq!(f.state(), asks, "{what}");
    for after_us in [None, Some(SLOW_US), Some(100_000)] {
        if let Some(after_us) = after_us {
            tick(f, after_us);
        }
        let out = f.touch(twice);
        assert_eq!(
            (f.state(), out.command),
            (asks, None),
            "{what}, {after_us:?}"
        );
        for at in everywhere() {
            let out = f.touch(at);
            assert_eq!((f.state(), out.command), (asks, None), "{what}, elsewhere");
        }
    }
    tick(f, SETTLE_US - 100_001);
    f.touch(twice);
    assert_eq!(f.state(), asks, "{what}: a moment short of it");
    tick(f, 1);
    f.touch(twice)
}

/// **A double tap on a new file name's OK does not save the file plain**, where
/// OK and ENCRYPT FILE?'s No overlap: a kpub, a signed transaction and a
/// descriptor. A tap that lands after the half second writes it, as before.
#[test]
fn a_double_tap_on_a_new_file_name_writes_nothing() {
    let accept = dialog::zone(SCALE, dialog::Target::Accept).unwrap();
    let ok = keyboard::zone_in(
        SCALE,
        0,
        Typing::FileName.mode(false),
        keyboard::Target::Key(keyboard::Key::Ok),
    )
    .unwrap();
    let (x, y) = (ok.x.max(accept.x), ok.y.max(accept.y));
    assert!(ok.contains(x, y) && accept.contains(x, y));
    let twice = Event::Tap { x, y };
    for (i, (what, name, file)) in PLAIN.into_iter().enumerate() {
        let mut sd = card_with(&[]);
        let mut m = Memory::new();
        let mut f: Flow<'_, 6> = seeded(&mut m);
        naming(&mut f, &mut sd, i);
        assert_eq!(f.typed().0.as_bytes(), name);
        tick(&mut f, SLOW_US);
        let out = f.touch(twice);
        assert_eq!(out.command, Some(Command::Card(Job::Exists)), "{what}: OK");
        run_job(&mut f, &mut sd, Job::Exists);
        let out = stays_then_answers(&mut f, twice, what);
        assert_eq!(out.command, Some(Command::Card(Job::Write)), "{what}: No");
        run_job(&mut f, &mut sd, Job::Write);
        assert!(!on_card(&mut sd, file).is_empty(), "{what}: written plain");
    }
}

/// **Nor does a double tap on OVERWRITE**, over a plain file, whose place is
/// No's: the file stays as it was until ENCRYPT FILE? is read and answered.
#[test]
fn a_double_tap_on_overwrite_does_not_answer_encrypt_file() {
    for (i, (what, name, file)) in PLAIN.into_iter().enumerate() {
        let mut sd = card_with(&[(file, b"an older one")]);
        let mut m = Memory::new();
        let mut f: Flow<'_, 6> = seeded(&mut m);
        naming(&mut f, &mut sd, i);
        name_as(&mut f, &mut sd, name);
        assert_eq!(f.state(), State::BackupOverwrite, "{what}");
        read(&mut f);
        let twice = answer(dialog::Target::Accept);
        let out = f.touch(twice);
        assert_eq!(out.command, Some(Command::Card(Job::Read)), "{what}");
        run_job(&mut f, &mut sd, Job::Read);
        let out = stays_then_answers(&mut f, twice, what);
        assert_eq!(on_card(&mut sd, file), b"an older one", "{what}: not yet");
        assert_eq!(out.command, Some(Command::Card(Job::Write)), "{what}: No");
    }
}

/// **Nor does a double tap that leaves the warning before a save with no
/// password**: its CANCEL is where Yes is, its SAVE lifted early where No is,
/// and the two Backs are one place.
#[test]
fn a_double_tap_back_from_the_warning_does_not_answer_encrypt_file() {
    let save = answer(dialog::Target::Accept);
    for (what, twice) in [
        ("CANCEL", answer(dialog::Target::Cancel)),
        ("SAVE, lifted early", save),
        ("Back", back_button()),
    ] {
        let mut sd = card_with(&[]);
        let mut m = Memory::new();
        let mut f: Flow<'_, 6> = seeded(&mut m);
        name_a_backup(&mut f, &mut sd, b"SD0001", false);
        read(&mut f);
        f.touch(answer(dialog::Target::Accept));
        assert!(matches!(f.state(), State::BackupNoPassword { .. }), "No");
        tick(&mut f, SLOW_US);
        if point(twice) == point(save) {
            // Armed by a tap, then held for less than its time.
            f.touch(save);
            let (x, y) = point(save);
            f.step(Event::Press { x, y }, &mut Live);
            tick(&mut f, HOLD_US / 2);
            f.step(save, &mut Live);
        } else {
            f.touch(twice);
        }
        let out = stays_then_answers(&mut f, twice, what);
        assert_ne!(f.state(), State::KpubEncrypt, "{what}: answered now");
        assert_eq!(out.command, None, "{what}: and nothing written");
    }
}

/// **A double tap on Back leaves the question that comes back unanswered**:
/// from the check's keyboard, a file's password or a photo's descriptor, and
/// from the old descriptor's before a photo is written over. The two Backs are
/// one place.
#[test]
fn a_double_tap_on_back_leaves_the_question_up() {
    for (i, what) in QUESTIONS.iter().enumerate() {
        // A file's OVERWRITE? has no keyboard whose Back is the question.
        if i == 2 {
            continue;
        }
        let mut m = p4();
        let mut f = at_home(&mut m, true);
        let mut sd = comes_up(&mut f, i);
        let asks = f.state();
        read(&mut f);
        f.touch(answer(if i == 3 {
            dialog::Target::Accept
        } else {
            dialog::Target::Cancel
        }));
        if i == 0 {
            run_job(&mut f, &mut sd, Job::Read);
            type_on(&mut f, PASSWORD);
        } else {
            descriptor_type(&mut f, b"Roc");
        }
        tick(&mut f, SLOW_US);
        for tap in ["the first Back", "the second"] {
            let out = f.touch(back_button());
            unanswered(&f, &out, asks, &format!("{what}, {tap}"));
            tick(&mut f, 100_000);
        }
        read(&mut f);
        let out = f.touch(back_button());
        assert_ne!(f.state(), asks, "{what}: read, and Back answers");
        assert_eq!(in_use_backed(&f), i < 2, "{what}");
        assert_eq!(out.command.is_some(), i == 3, "{what}: the photos again");
    }
}
