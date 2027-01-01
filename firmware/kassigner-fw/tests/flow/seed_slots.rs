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

//! Seeds and their slots: loaded, generated, put in use, deleted, and the
//! passphrase.

use super::*;

/// A tap on the seeds screen, on page 0.
pub(crate) fn on_seeds(f: &Flow<'_, 6>, t: seeds::Target) -> Event<'static> {
    let rows: Vec<_> = (0..f.seed_count()).filter_map(|i| f.seed(i)).collect();
    tap_in(seeds::zone(SCALE, &rows, 6, 0, t).expect("on the seeds screen"))
}

/// A second seed, for the tests that hold two.
fn other_seedqr() -> Vec<u8> {
    let m = bip39::from_entropy(&[9u8; 16]).unwrap();
    let mut out = [0u8; slot::SEEDQR_MAX];
    let n = slot::to_seedqr(&m, &mut out);
    out[..n].to_vec()
}

// ── Seed ────────────────────────────────────────────────────────────────────

/// A scanned SeedQR is stored only once Load is tapped, then is the seed in
/// use.
#[test]
fn a_seedqr_is_loaded_only_on_load() {
    let mut m = Memory::new();
    let mut f: Flow<'_, 6> = booted(&mut m, &[]);
    f.step(scan(), &mut Live);
    let digits = seedqr();
    f.step(Event::Code(&digits), &mut Live);
    assert_eq!(f.state(), State::Loading);
    assert_eq!(f.seed_count(), 0, "nothing stored while asking");
    assert_eq!(f.fingerprint(), None);

    f.touch(answer(dialog::Target::Accept));
    assert_eq!(
        f.seed_count(),
        0,
        "nothing stored while the passphrase is asked"
    );
    let out = f.step(no_passphrase(), &mut Live);
    assert_eq!(
        out.screen,
        Screen::Opening {
            done: 0,
            total: OPEN_STEPS
        },
        "stored, and being opened where the screen can show it"
    );
    assert_eq!(f.seed_count(), 1);
    opened(&mut f);
    assert_eq!(f.state(), State::Seeds { page: 0 });
    let row = f.seed(0).expect("a row");
    assert_eq!(row.fingerprint, wallet().fingerprint());
    assert_eq!(row.kind, seeds::Kind::Words12);
    assert!(row.active && !row.passphrase);
}

/// Cancelling a read SeedQR stores nothing and drops the words.
#[test]
fn a_seedqr_can_be_refused() {
    for t in [dialog::Target::Cancel, dialog::Target::Nav(Nav::Back)] {
        let mut m = Memory::new();
        let mut f: Flow<'_, 6> = booted(&mut m, &[]);
        f.step(scan(), &mut Live);
        let digits = seedqr();
        f.step(Event::Code(&digits), &mut Live);
        f.touch(answer(t));
        assert_eq!(f.state(), State::Home, "{t:?}");
        assert_eq!(f.seed_count(), 0);
        // The words went with the question: Load has nothing to load.
        assert_eq!(
            f.step(Event::Tick { now_us: 1 }, &mut Live).screen,
            Screen::Home
        );
    }
}

/// Something neither a request nor a SeedQR is refused, then Home.
#[test]
fn a_code_that_is_not_a_seedqr_is_refused() {
    let mut m = Memory::new();
    let mut f: Flow<'_, 1> = booted(&mut m, &[]);
    f.step(scan(), &mut Live);
    let out = f.step(Event::Code(b"hello"), &mut Live);
    assert_eq!(f.state(), State::Refused(Refusal::NotRecognised));
    assert_eq!(out.command, Some(Command::CameraOff));
    first_tick(&mut f);
    f.step(Event::Tick { now_us: 1 << 40 }, &mut Live);
    assert_eq!(f.state(), State::Home);
    assert_eq!(f.fingerprint(), None);
}

/// Seed words are a seed: twelve or twenty-four list words, any case,
/// spaced or on lines (as a Plain Words QR holds them), in one code or in
/// frames, bring LOAD SEED?. List words that are not a phrase are refused,
/// never shown; fewer than twelve are refused as other text.
#[test]
fn the_main_scanner_reads_seed_words() {
    let phrase = |m: &bip39::Mnemonic| {
        (0..m.len())
            .map(|i| m.word(i).unwrap())
            .collect::<Vec<_>>()
            .join(" ")
    };
    let twelve = phrase(&bip39::from_entropy(&[9u8; 16]).unwrap());
    let twenty_four = phrase(&bip39::from_entropy(&[7u8; 32]).unwrap());
    let shouted = twelve.to_uppercase().replace(' ', "\n");
    for (text, words) in [(&twelve, 12), (&twenty_four, 24), (&shouted, 12)] {
        let mut m = Memory::new();
        let mut f: Flow<'_, 1> = booted(&mut m, &[]);
        f.step(scan(), &mut Live);
        let out = f.step(Event::Code(text.as_bytes()), &mut Live);
        assert_eq!(f.state(), State::Loading, "{text}");
        assert_eq!(out.screen, Screen::Loading { words });
        assert_eq!(out.command, Some(Command::CameraOff));
        assert_eq!(f.seed_count(), 0, "nothing stored while asking");
    }
    let mut m = Memory::new();
    let mut f: Flow<'_, 1> = booted(&mut m, &[]);
    f.step(scan(), &mut Live);
    f.step(Event::Opaque(twelve.as_bytes()), &mut Live);
    assert_eq!(f.state(), State::Loading, "in frames");

    // A bad checksum, a word too many: refused.
    let mut words: Vec<&str> = twelve.split(' ').collect();
    words.swap(0, 1);
    let swapped = words.join(" ");
    let thirteen = format!("{twelve} abandon");
    for text in [&swapped, &thirteen] {
        if bip39::from_words(text.split(' ')).is_ok() {
            continue;
        }
        let mut m = Memory::new();
        let mut f: Flow<'_, 1> = booted(&mut m, &[]);
        f.step(scan(), &mut Live);
        f.step(Event::Code(text.as_bytes()), &mut Live);
        assert_eq!(f.state(), State::Refused(Refusal::NotASeed), "{text}");
    }

    // Eleven words are other text: unrecognised in one code, Sign
    // Message's in frames.
    let eleven = twelve.split(' ').take(11).collect::<Vec<_>>().join(" ");
    let mut m = Memory::new();
    let mut f: Flow<'_, 1> = booted(&mut m, &[]);
    f.step(scan(), &mut Live);
    f.step(Event::Code(eleven.as_bytes()), &mut Live);
    assert_eq!(f.state(), State::Refused(Refusal::NotRecognised));
    let mut m = Memory::new();
    let mut f: Flow<'_, 1> = booted(&mut m, &[]);
    f.step(scan(), &mut Live);
    f.step(Event::Opaque(eleven.as_bytes()), &mut Live);
    assert_eq!(f.state(), State::Refused(Refusal::PlainText));
}

/// Of two seeds the last loaded is in use; a tap on the other's row puts it
/// in use, and the fingerprint follows.
#[test]
fn a_tap_on_a_seed_puts_it_in_use() {
    let mut m = Memory::new();
    let mut f: Flow<'_, 6> = booted(&mut m, &[]);
    load(&mut f, &seedqr());
    f.step(home_button(), &mut Live);
    load(&mut f, &other_seedqr());
    assert_eq!(f.seed_count(), 2);
    let second = f.fingerprint().expect("in use");
    assert_ne!(second, wallet().fingerprint());
    assert!(f.seed(1).unwrap().active && !f.seed(0).unwrap().active);

    let row0 = on_seeds(&f, seeds::Target::Row(0));
    f.step(row0, &mut Live);
    opened(&mut f);
    assert_eq!(f.state(), State::Seeds { page: 0 });
    assert_eq!(f.fingerprint(), Some(wallet().fingerprint()));
    assert!(f.seed(0).unwrap().active && !f.seed(1).unwrap().active);
}

/// Delete asks first; Cancel keeps the seed, Delete wipes the slot and
/// closes the wallet of the seed in use.
#[test]
fn a_seed_is_deleted_only_on_delete() {
    let mut m = Memory::new();
    let mut f: Flow<'_, 6> = booted(&mut m, &[]);
    load(&mut f, &seedqr());
    let del = on_seeds(&f, seeds::Target::Delete(0));
    let delete = answer(dialog::Target::Accept);
    let (Event::Tap { x, y }, Event::Tap { x: ox, y: oy }) =
        (delete, answer(dialog::Target::Cancel))
    else {
        unreachable!()
    };

    // Cancel keeps it.
    let out = f.step(del, &mut Live);
    assert_eq!(
        out.screen,
        Screen::Deleting {
            slot: 0,
            hold: None
        }
    );
    f.touch(answer(dialog::Target::Cancel));
    assert_eq!(f.state(), State::Seeds { page: 0 });
    assert_eq!(f.seed_count(), 1);

    // A tap on Delete arms it, deleting nothing.
    f.step(del, &mut Live);
    let out = f.touch(delete);
    assert_eq!(
        out.screen,
        Screen::Deleting {
            slot: 0,
            hold: Some(0)
        }
    );
    assert_eq!(f.seed_count(), 1);

    // Lifted before the time: kept.
    f.step(Event::Tick { now_us: 10 }, &mut Live);
    f.step(Event::Press { x, y }, &mut Live);
    f.step(
        Event::Tick {
            now_us: 10 + HOLD_US / 2,
        },
        &mut Live,
    );
    f.step(delete, &mut Live);
    assert_eq!(f.state(), State::Seeds { page: 0 });
    assert_eq!(f.seed_count(), 1, "released at half the time");

    // Slid off before the time: kept.
    f.step(del, &mut Live);
    f.touch(delete);
    f.step(Event::Press { x, y }, &mut Live);
    f.step(Event::Drag { x: ox, y: oy }, &mut Live);
    assert_eq!(f.state(), State::Seeds { page: 0 });
    assert_eq!(f.seed_count(), 1, "slid onto Cancel");
    // The lift where it slid to hits nothing on the seeds screen.
    f.step(answer(dialog::Target::Cancel), &mut Live);
    assert_eq!(f.state(), State::Seeds { page: 0 });

    // Held for the time: gone, with its wallet.
    f.step(del, &mut Live);
    f.touch(delete);
    let t = 1_000_000;
    f.step(Event::Tick { now_us: t }, &mut Live);
    f.step(Event::Press { x, y }, &mut Live);
    let out = f.step(
        Event::Tick {
            now_us: t + HOLD_US / 4,
        },
        &mut Live,
    );
    assert_eq!(
        out.screen,
        Screen::Deleting {
            slot: 0,
            hold: Some(25)
        }
    );
    f.step(
        Event::Tick {
            now_us: t + HOLD_US - 1,
        },
        &mut Live,
    );
    assert_eq!(f.seed_count(), 1, "not a microsecond early");
    f.step(
        Event::Tick {
            now_us: t + HOLD_US,
        },
        &mut Live,
    );
    assert_eq!(f.state(), State::Seeds { page: 0 });
    assert_eq!(f.seed_count(), 0);
    assert_eq!(f.fingerprint(), None, "the wallet went with its seed");

    // The holding finger lifts on the seeds screen, on a `+` row: the end
    // of the hold, not a tap there.
    f.step(delete, &mut Live);
    assert_eq!(f.state(), State::Seeds { page: 0 }, "not taken to Tools");
    // The next touch pressed and lifted here is a tap.
    f.step(Event::Press { x, y }, &mut Live);
    f.step(delete, &mut Live);
    assert!(matches!(f.state(), State::Menu { .. }), "{:?}", f.state());
}

/// Full slots refuse one more seed and keep the ones they have.
#[test]
fn full_slots_refuse_another_seed() {
    let mut m = Memory::new();
    let mut f: Flow<'_, 1> = booted(&mut m, &[]);
    load(&mut f, &seedqr());
    f.step(home_button(), &mut Live);
    f.step(scan(), &mut Live);
    let other = other_seedqr();
    f.step(Event::Code(&other), &mut Live);
    f.touch(answer(dialog::Target::Accept));
    f.step(no_passphrase(), &mut Live);
    assert_eq!(f.state(), State::Refused(Refusal::SlotsFull));
    assert_eq!(f.fingerprint(), Some(wallet().fingerprint()));
}

/// Load opens the passphrase keyboard, storing nothing; what is typed is
/// never on the printed screen; OK asks for it again, and the second OK
/// stores the seed only if both match, a mismatch starting both again; Back
/// drops the seed and what was typed, on either keyboard.
#[test]
fn a_loaded_seed_takes_its_passphrase_from_the_keyboard() {
    use kassigner_fw::flow::Typing;
    let mut m = Memory::new();
    let mut f: Flow<'_, 6> = booted(&mut m, &[]);
    f.step(scan(), &mut Live);
    let digits = seedqr();
    f.step(Event::Code(&digits), &mut Live);
    let out = f.touch(answer(dialog::Target::Accept));
    assert_eq!(f.state(), State::Passphrase { page: 0 });
    assert!(matches!(
        out.screen,
        Screen::Keyboard {
            typing: Typing::Passphrase,
            page: 0,
            ..
        }
    ));
    assert_eq!(f.seed_count(), 0);

    // "aB 1" across three pages, with a deletion and a cursor move.
    let first = f.step(key(0, keyboard::Key::Char(b'a')), &mut Live).screen;
    f.step(key(0, keyboard::Key::Char(b'x')), &mut Live);
    f.step(key(0, keyboard::Key::Delete), &mut Live);
    f.step(key(0, keyboard::Key::Page), &mut Live);
    assert_eq!(f.state(), State::Passphrase { page: 1 });
    f.step(key(1, keyboard::Key::Char(b'B')), &mut Live);
    f.step(key(1, keyboard::Key::Page), &mut Live);
    f.step(key(2, keyboard::Key::Char(b'1')), &mut Live);
    f.step(key(2, keyboard::Key::Left), &mut Live);
    let out = f.step(key(2, keyboard::Key::Space), &mut Live);
    assert_eq!(f.typed(), ("aB 1", 3));
    assert_ne!(out.screen, first, "every edit is a new screen to draw");
    let printed = format!("{:?}", out.screen);
    assert!(
        !printed.contains("aB"),
        "the text is not on the screen: {printed}"
    );

    // OK: asked again on an empty line, nothing stored yet.
    f.step(key(2, keyboard::Key::Ok), &mut Live);
    assert_eq!(f.state(), State::PassphraseAgain { page: 2 });
    assert_eq!(f.typed(), ("", 0), "the first is not on the line");
    assert_eq!(f.keyboard_note(), Some(keyboard::Note::Again));
    assert_eq!(f.seed_count(), 0);

    // Typed again wrong: both start again, nothing stored.
    f.step(key(2, keyboard::Key::Char(b'1')), &mut Live);
    f.step(key(2, keyboard::Key::Ok), &mut Live);
    assert_eq!(f.state(), State::Passphrase { page: 2 });
    assert_eq!(f.keyboard_note(), Some(keyboard::Note::NoMatch));
    assert_eq!(f.typed(), ("", 0));
    assert_eq!(f.seed_count(), 0);

    // "aB 1" again from page 2: a, B and 1 sit on pages 0, 1 and 2.
    let type_ab1 = |f: &mut Flow<'_, 6>| {
        let mut at = 2;
        for (page, c) in [(0, b'a'), (1, b'B'), (2, b'1')] {
            while at != page {
                f.step(key(at, keyboard::Key::Page), &mut Live);
                at = keyboard::next_page(at);
            }
            f.step(key(page, keyboard::Key::Char(c)), &mut Live);
        }
        f.step(key(2, keyboard::Key::Left), &mut Live);
        f.step(key(2, keyboard::Key::Space), &mut Live);
    };

    // Typed twice the same, and read: stored with it, and both wiped.
    type_ab1(&mut f);
    assert_eq!(
        f.keyboard_note(),
        Some(keyboard::Note::Count { used: 4, of: 64 }),
        "a key takes No match away, for the count"
    );
    f.step(key(2, keyboard::Key::Ok), &mut Live);
    type_ab1(&mut f);
    assert_eq!(f.typed(), ("aB 1", 3));
    f.step(key(2, keyboard::Key::Ok), &mut Live);
    use_typed(&mut f);
    assert!(matches!(f.state(), State::Opening { .. }));
    assert_eq!(f.typed(), ("", 0));
    let seed = f.seed(0).expect("stored");
    assert!(seed.passphrase, "with its passphrase");

    // Back, on either keyboard: nothing stored, nothing kept.
    for twice in [false, true] {
        let mut m = Memory::new();
        let mut f: Flow<'_, 6> = booted(&mut m, &[]);
        f.step(scan(), &mut Live);
        f.step(Event::Code(&digits), &mut Live);
        f.touch(answer(dialog::Target::Accept));
        f.step(key(0, keyboard::Key::Char(b'q')), &mut Live);
        if twice {
            f.step(key(0, keyboard::Key::Ok), &mut Live);
            f.step(key(0, keyboard::Key::Char(b'q')), &mut Live);
            assert_eq!(f.state(), State::PassphraseAgain { page: 0 });
        }
        f.step(back_button(), &mut Live);
        assert_eq!(f.state(), State::Home);
        assert_eq!(f.seed_count(), 0);
        assert_eq!(f.typed(), ("", 0));
        assert!(!f.holds_secret(), "the first entry wiped too");
    }
}

/// **While "No match" shows, OK does nothing**: a double tap on the OK that
/// found it would store the seed with no passphrase. A character, Space or
/// the page key takes it away; OK on an empty line then stores the seed with
/// none, and the same passphrase typed twice with it.
#[test]
fn ok_does_nothing_while_no_match_shows() {
    use keyboard::Key;
    // "a", then "b": no match, and OK twice more changes nothing.
    fn no_match(m: &mut Memory) -> Flow<'_, 6> {
        let mut f = booted(m, &[]);
        f.step(scan(), &mut Live);
        f.step(Event::Code(&seedqr()), &mut Live);
        f.touch(answer(dialog::Target::Accept));
        let mut out = None;
        for k in [Key::Char(b'a'), Key::Ok, Key::Char(b'b'), Key::Ok] {
            out = Some(f.touch(key(0, k)));
        }
        let said = out.expect("four keys").screen;
        for tap in ["the second tap", "the third"] {
            let out = f.touch(key(0, Key::Ok));
            assert_eq!(f.seed_count(), 0, "{tap} on OK stored the seed");
            assert_eq!(f.state(), State::Passphrase { page: 0 }, "{tap}");
            assert_eq!(f.keyboard_note(), Some(keyboard::Note::NoMatch), "{tap}");
            assert_eq!(out.screen, said, "{tap}: the same screen");
        }
        f
    }

    // Each key that takes it away, back to an empty line, then OK.
    for (keys, page) in [
        (&[Key::Char(b'a'), Key::Delete][..], 0),
        (&[Key::Space, Key::Delete], 0),
        (&[Key::Page], 1),
    ] {
        let mut m = Memory::new();
        let mut f = no_match(&mut m);
        for &k in keys {
            f.touch(key(0, k));
            assert_ne!(f.keyboard_note(), Some(keyboard::Note::NoMatch), "{k:?}");
        }
        assert_eq!(f.typed(), ("", 0));
        f.touch(key(page, Key::Ok));
        let seed = f.seed(0).expect("stored");
        assert!(!seed.passphrase, "with none, after {keys:?}");
    }

    let mut m = Memory::new();
    let mut f = no_match(&mut m);
    for _ in 0..2 {
        f.touch(key(0, Key::Char(b'a')));
        f.touch(key(0, Key::Ok));
    }
    use_typed(&mut f);
    let seed = f.seed(0).expect("stored");
    assert!(seed.passphrase, "with the one typed twice");
}

/// A passphrase stops at 64 characters and says so: its count beside the
/// line from the start, and at the limit the keys that type dead, on both
/// keyboards. One cut short without a word, typed the same way twice, would
/// open a wallet other than the one its owner wrote down. Delete makes room.
#[test]
fn a_passphrase_at_its_limit_says_so_and_takes_no_more() {
    let count = |used| Some(keyboard::Note::Count { used, of: 64 });
    let q = || key(0, keyboard::Key::Char(b'q'));
    let mut m = Memory::new();
    let mut f: Flow<'_, 6> = booted(&mut m, &[]);
    f.step(scan(), &mut Live);
    let digits = seedqr();
    f.step(Event::Code(&digits), &mut Live);
    f.touch(answer(dialog::Target::Accept));
    assert_eq!(f.state(), State::Passphrase { page: 0 });
    assert_eq!(f.keyboard_note(), count(0));
    assert!(!f.typed_full());

    for again in [false, true] {
        for _ in 0..63 {
            f.step(q(), &mut Live);
        }
        assert!(!f.typed_full(), "one short of the limit");
        let before = f.step(q(), &mut Live).screen;
        assert_eq!(f.typed().0.len(), 64);
        assert!(f.typed_full());
        assert_eq!(f.keyboard_note(), count(64), "the count, not Again");

        // A 65th character and a space: nothing typed, nothing drawn anew.
        for dead in [q(), key(0, keyboard::Key::Space)] {
            let out = f.step(dead, &mut Live);
            assert_eq!(f.typed().0.len(), 64);
            assert_eq!(out.screen, before, "the same screen");
        }

        // Delete makes room for one, and no more.
        f.step(key(0, keyboard::Key::Delete), &mut Live);
        assert_eq!(
            f.keyboard_note(),
            if again {
                Some(keyboard::Note::Again)
            } else {
                count(63)
            }
        );
        f.step(q(), &mut Live);
        f.step(q(), &mut Live);
        assert_eq!(f.typed().0.len(), 64);

        // OK still counts on a full line.
        f.step(key(0, keyboard::Key::Ok), &mut Live);
        if !again {
            assert_eq!(f.state(), State::PassphraseAgain { page: 0 });
            assert_eq!(f.keyboard_note(), Some(keyboard::Note::Again));
        }
    }
    assert_eq!(
        f.state(),
        State::UseTyped { password: false },
        "64 and 64 match"
    );
    use_typed(&mut f);
    assert!(
        matches!(f.state(), State::Opening { .. }),
        "and all 64 are stored"
    );
}

/// 512-byte camera samples needed for `bits` at the credited rate: 43 for
/// 128 at one bit per 160 bytes.
fn camera_samples_for(bits: u32) -> u8 {
    bits.div_ceil(512 / kassigner_fw::limits::CAMERA_BYTES_PER_BIT) as u8
}

/// A seed is made from the unit's sources, its words shown, its passphrase
/// asked, and stored; LATER on BACKUP CHECK leaves it with no backup.
#[test]
fn a_seed_is_generated_from_every_source_then_stored() {
    let mut m = Memory::new();
    let mut f: Flow<'_, 1> = booted(&mut m, &[Source::Camera, Source::Touch]);
    let command = new_seed(&mut f, &mut Live);
    assert_eq!(f.state(), State::Generating);
    assert_eq!(command, Some(Command::SamplesOn));
    assert_eq!(
        f.step(Event::Tick { now_us: 0 }, &mut Live).screen,
        Screen::Generating {
            credited: 0,
            share: 128,
            short: Some(Source::Camera),
        }
    );

    // The camera fills only its share; the seed waits on touch.
    for salt in 0..camera_samples_for(128) {
        let s = camera_sample(salt);
        f.step(Event::CameraSample(&s), &mut Live);
    }
    assert_eq!(f.state(), State::Generating);
    let Screen::Generating {
        credited, short, ..
    } = f.step(Event::Tick { now_us: 1 }, &mut Live).screen
    else {
        panic!("still generating");
    };
    assert_eq!(credited, 128, "the camera stops at its share");
    assert_eq!(short, Some(Source::Touch));

    // Moving touches, half a bit each, until the seed is made.
    let mut out = None;
    for i in 0..1000u16 {
        let o = f.step(
            Event::TouchMoved {
                x: i % 300,
                y: (i * 7) % 200,
                since_us: 40_000 + u32::from(i),
            },
            &mut Live,
        );
        if matches!(f.state(), State::ShowWords { .. }) {
            out = Some(o);
            break;
        }
    }
    let out = out.expect("a seed was made from 256 moving touches");
    assert_eq!(out.command, Some(Command::SamplesOff));
    // Its words, a tap each, nothing stored meanwhile.
    assert_eq!(f.state(), State::ShowWords { pos: 0 });
    assert_eq!(f.seed_count(), 0);
    for i in 0..12u8 {
        assert_eq!(f.state(), State::ShowWords { pos: i });
        assert!(f.shown_word().is_some());
        f.step(on_choice(0), &mut Live);
    }
    assert_eq!(f.state(), State::BackupAsk { by: Check::Words });
    f.touch(answer(dialog::Target::Accept));
    // Its passphrase next, as a dice seed's: nothing stored until then.
    assert_eq!(f.state(), State::Passphrase { page: 0 });
    assert_eq!(f.seed_count(), 0);
    f.step(no_passphrase(), &mut Live);
    assert_eq!(f.seed_count(), 1);
    opened(&mut f);
    assert_eq!(f.state(), State::Seeds { page: 0 });
    assert!(f.fingerprint().is_some());
    assert!(!f.seed(0).expect("the seed").passphrase, "none was typed");
    assert!(!in_use_backed(&f), "LATER: no backup yet");
}

/// New Seed up to BACKUP CHECK answered LATER: the passphrase keyboard is
/// up and the seed waits, unstored.
fn new_seed_at_its_passphrase(f: &mut Flow<'_, 2>) {
    assert_eq!(new_seed(f, &mut Live), Some(Command::SamplesOn));
    for salt in 0..camera_samples_for(kassigner_fw::limits::SEED_MIN_BITS) {
        let s = camera_sample(salt);
        f.step(Event::CameraSample(&s), &mut Live);
    }
    for i in 0..12u8 {
        assert_eq!(f.state(), State::ShowWords { pos: i });
        f.step(on_choice(0), &mut Live);
    }
    assert_eq!(f.state(), State::BackupAsk { by: Check::Words });
    f.touch(answer(dialog::Target::Accept));
    assert_eq!(f.state(), State::Passphrase { page: 0 });
    assert_eq!(f.seed_count(), 0);
}

/// New Seed's passphrase is typed twice, as every seed's: a mismatch starts
/// both again and stores nothing; the same twice stores the seed with it.
/// The backup mark follows the words, not the passphrase.
#[test]
fn a_new_seed_takes_a_passphrase_typed_twice() {
    let mut m = Memory::new();
    let mut f: Flow<'_, 2> = booted(&mut m, &[Source::Camera]);
    new_seed_at_its_passphrase(&mut f);

    // Two different lines: asked again from the start, nothing stored.
    type_on(&mut f, b"one");
    press(&mut f, keyboard::Key::Ok);
    assert!(matches!(f.state(), State::PassphraseAgain { .. }));
    type_on(&mut f, b"two");
    press(&mut f, keyboard::Key::Ok);
    assert!(matches!(f.state(), State::Passphrase { .. }));
    assert_eq!(f.typed().0, "");
    assert_eq!(f.seed_count(), 0);

    // The same twice: stored with it.
    type_on(&mut f, b"one");
    press(&mut f, keyboard::Key::Ok);
    type_on(&mut f, b"one");
    press(&mut f, keyboard::Key::Ok);
    use_typed(&mut f);
    assert_eq!(f.seed_count(), 1);
    opened(&mut f);
    let seed = f.seed(0).expect("the seed");
    assert!(seed.passphrase, "stored with its passphrase");
    assert!(!seed.backed, "LATER: a passphrase is not a backup");
}

/// Back on New Seed's passphrase drops the seed, as on any seed's: nothing
/// is stored and nothing waits.
#[test]
fn back_on_a_new_seeds_passphrase_drops_it() {
    let mut m = Memory::new();
    let mut f: Flow<'_, 2> = booted(&mut m, &[Source::Camera]);
    new_seed_at_its_passphrase(&mut f);
    type_on(&mut f, b"x");
    f.step(back_button(), &mut Live);
    assert_eq!(f.state(), State::Home);
    assert_eq!(f.seed_count(), 0);
    assert_eq!(f.typed().0, "");
}

/// A dead generator refuses the seed at the last step; nothing is stored.
#[test]
fn a_dead_generator_refuses_the_seed() {
    let mut m = Memory::new();
    let mut f: Flow<'_, 1> = booted(&mut m, &[Source::Camera]);
    new_seed(&mut f, &mut Dead);
    // The only source, so the camera's share is all 256.
    for salt in 0..camera_samples_for(kassigner_fw::limits::SEED_MIN_BITS) {
        let s = camera_sample(salt);
        f.step(Event::CameraSample(&s), &mut Dead);
    }
    assert_eq!(f.state(), State::Refused(Refusal::NoEntropy));
    assert_eq!(f.seed_count(), 0, "nothing stored");
    first_tick(&mut f);
    f.step(Event::Tick { now_us: 1 << 40 }, &mut Dead);
    assert_eq!(f.state(), State::Home);
}

/// The back button leaves Generating, dropping the collector.
#[test]
fn generating_can_be_cancelled() {
    let mut m = Memory::new();
    let mut f: Flow<'_, 1> = booted(&mut m, &[Source::Camera]);
    new_seed(&mut f, &mut Live);
    let s = camera_sample(1);
    f.step(Event::CameraSample(&s), &mut Live);
    // A tap anywhere but the back button is a touch for the seed.
    let out = f.step(tap_in(Zone::new(160, 120, 1, 1)), &mut Live);
    assert_eq!(f.state(), State::Generating);
    assert_eq!(out.command, None);
    let out = f.step(back_button(), &mut Live);
    assert_eq!(
        f.state(),
        State::Menu {
            menu: MenuId::SeedTools,
            page: 0
        },
        "back where it was started"
    );
    assert_eq!(out.command, Some(Command::SamplesOff));
    // Starting again starts from nothing, its count asked again.
    f.step(item(&menu::SEED_TOOLS, 0), &mut Live);
    let out = f.step(
        tap_in(
            kassigner_fw::ui::words::count_zone(SCALE, kassigner_fw::ui::words::Target::Words(12))
                .unwrap(),
        ),
        &mut Live,
    );
    assert!(matches!(out.screen, Screen::Generating { credited: 0, .. }));
}

/// New Seed asks 12 or 24 words before its capture; Back there returns to
/// Seed Tools with nothing started.
#[test]
fn new_seed_asks_its_count_first() {
    use kassigner_fw::flow::CountFor;
    let mut m = Memory::new();
    let mut f: Flow<'_, 1> = booted(&mut m, &[Source::Camera]);
    f.step(card(2), &mut Live);
    f.step(item(&menu::TOOLS, 0), &mut Live);
    let out = f.step(item(&menu::SEED_TOOLS, 0), &mut Live);
    assert_eq!(
        out.screen,
        Screen::WordCount {
            action: CountFor::NewSeed
        }
    );
    assert_eq!(out.command, None, "no capture before the count");
    assert_eq!(CountFor::NewSeed.title(), "NEW SEED");
    f.step(back_button(), &mut Live);
    assert_eq!(
        f.state(),
        State::Menu {
            menu: MenuId::SeedTools,
            page: 0
        }
    );
}

/// The same capture makes either length: 24 words keep the pool's whole
/// hash, 12 its first half, so a 12-word seed's entropy is the first 16
/// bytes of the 24-word one's made from the same samples.
#[test]
fn twenty_four_words_keep_the_whole_hash() {
    fn made(words: u8) -> Vec<u8> {
        let mut m = Memory::new();
        let mut f: Flow<'_, 1> = booted(&mut m, &[Source::Camera]);
        assert_eq!(
            new_seed_of(&mut f, &mut Live, words),
            Some(Command::SamplesOn)
        );
        assert_eq!(f.state(), State::Generating);
        for salt in 0..camera_samples_for(kassigner_fw::limits::SEED_MIN_BITS) {
            let s = camera_sample(salt);
            f.step(Event::CameraSample(&s), &mut Live);
        }
        let mut shown = Vec::new();
        for i in 0..words {
            assert_eq!(f.state(), State::ShowWords { pos: i });
            shown.push(f.shown_word().expect("a word"));
            f.step(on_choice(0), &mut Live);
        }
        assert_eq!(f.state(), State::BackupAsk { by: Check::Words });
        let phrase = bip39::from_words(shown.iter().copied()).expect("a phrase");
        assert_eq!(phrase.len(), usize::from(words));
        let mut entropy = [0u8; 32];
        let n = phrase.entropy(&mut entropy).expect("its entropy");
        entropy[..n].to_vec()
    }
    let twelve = made(12);
    let twenty_four = made(24);
    assert_eq!(twelve.len(), 16);
    assert_eq!(twenty_four.len(), 32);
    assert_eq!(twelve[..], twenty_four[..16]);
}

/// A 32-byte code shaped as a v1.0.7 set's last frame is held until its
/// frame zero comes, which for about one 24-word compact SeedQR in 266,000
/// never does. Read alone for `SEED_HINT_US`, the scan screen says how else
/// to load it. A gap over `SEED_GAP_US` restarts the count, a frame of a set
/// clears the line, and a new scan starts without it.
#[test]
fn a_seed_held_as_a_v107_frame_is_named_after_a_while() {
    use kassigner_fw::flow::{SEED_GAP_US, SEED_HINT_US};
    let mut m = Memory::new();
    let mut f: Flow<'_, 1> = seeded(&mut m);
    let start = 10_000_000;
    let read = |f: &mut Flow<'_, 1>, now_us: u64| {
        f.step(Event::Tick { now_us }, &mut Live);
        f.step(Event::LastFrameOrSeed, &mut Live).screen
    };
    let hinted = |hint: bool| Screen::Scanning {
        have: 0,
        total: 0,
        received: 0,
        hint,
    };

    // Read twice a second: no line until the time is reached.
    f.step(scan(), &mut Live);
    let mut t = start;
    while t - start < SEED_HINT_US {
        assert_eq!(
            read(&mut f, t),
            hinted(false),
            "at {} ms",
            (t - start) / 1000
        );
        t += 500_000;
    }
    assert_eq!(read(&mut f, t), hinted(true));
    assert_eq!(f.state(), State::Scanning, "and the scan goes on");

    // A frame of a set: the held code was one of its frames.
    let out = f.step(
        Event::Progress {
            have: 1,
            total: 15,
            received: 1 << 14,
        },
        &mut Live,
    );
    assert_eq!(
        out.screen,
        Screen::Scanning {
            have: 1,
            total: 15,
            received: 1 << 14,
            hint: false
        }
    );

    // Reads further apart than the gap never add up.
    f.step(back_button(), &mut Live);
    f.step(scan(), &mut Live);
    let gap = SEED_GAP_US + 1;
    for k in 0..4 {
        assert_eq!(read(&mut f, t + k * gap), hinted(false), "read {k}");
    }

    // A line shown is gone from the next scan.
    let mut u = t + 4 * gap;
    let from = u;
    while u - from <= SEED_HINT_US {
        read(&mut f, u);
        u += 500_000;
    }
    assert_eq!(read(&mut f, u), hinted(true));
    f.step(back_button(), &mut Live);
    assert_eq!(f.step(scan(), &mut Live).screen, hinted(false));
}

/// **A BIP85 child's index and the keypad's digits go with the last
/// seed.** The idle wipe runs only while a seed or something typed towards
/// one is held, so with the last seed deleted nothing else would clear
/// them. Deleting a seed while another stays keeps them, as the idle wipe
/// still covers them.
#[test]
fn the_last_seed_takes_the_index_and_digits_with_it() {
    use kassigner_fw::ui::bip85::{zone, Target};
    use kassigner_fw::ui::keypad;
    use kassigner_fw::ui::words::{count_zone, Target as Count};

    // On BIP85 Child: the index set to 42 on the keypad, then 7 typed and
    // left with Back; home, then the seeds screen.
    fn index_typed(f: &mut Flow<'_, 6>) {
        seed_tool(f, 5);
        f.step(
            tap_in(count_zone(SCALE, Count::Words(12)).unwrap()),
            &mut Live,
        );
        assert_eq!(f.state(), State::Bip85);
        let key = |k| tap_in(keypad::zone(SCALE, keypad::Target::Key(k)).unwrap());
        f.step(tap_in(zone(SCALE, true, Target::Index).unwrap()), &mut Live);
        f.step(key(keypad::Key::Digit(4)), &mut Live);
        f.step(key(keypad::Key::Digit(2)), &mut Live);
        f.step(key(keypad::Key::Go), &mut Live);
        assert_eq!(f.state(), State::Bip85);
        f.step(
            tap_in(zone(SCALE, false, Target::Index).unwrap()),
            &mut Live,
        );
        f.step(key(keypad::Key::Digit(7)), &mut Live);
        f.step(
            tap_in(keypad::zone(SCALE, keypad::Target::Nav(Nav::Back)).unwrap()),
            &mut Live,
        );
        assert_eq!(f.state(), State::Bip85);
        f.step(home_button(), &mut Live);
        f.step(card(1), &mut Live);
        assert_eq!(f.state(), State::Seeds { page: 0 });
        assert!(f.keeps_index(), "the index and the digits are held");
    }
    // Slot 0 deleted: Delete, then held for the time.
    fn delete_first(f: &mut Flow<'_, 6>, t: u64) {
        f.step(on_seeds(f, seeds::Target::Delete(0)), &mut Live);
        f.touch(answer(dialog::Target::Accept));
        let Event::Tap { x, y } = answer(dialog::Target::Accept) else {
            unreachable!()
        };
        f.step(Event::Tick { now_us: t }, &mut Live);
        f.step(Event::Press { x, y }, &mut Live);
        f.step(
            Event::Tick {
                now_us: t + HOLD_US,
            },
            &mut Live,
        );
        assert_eq!(f.state(), State::Seeds { page: 0 });
    }

    // One seed, deleted: they go with it, with nothing left to wipe.
    let mut m = Memory::new();
    let mut f: Flow<'_, 6> = booted(&mut m, &[]);
    load(&mut f, &seedqr());
    f.step(home_button(), &mut Live);
    index_typed(&mut f);
    delete_first(&mut f, 1_000_000);
    assert_eq!(f.seed_count(), 0);
    assert!(!f.keeps_index(), "gone with the last seed");
    assert!(!f.holds_secret());

    // Two seeds, one deleted: kept, the other seed still held.
    let mut m = Memory::new();
    let mut f: Flow<'_, 6> = booted(&mut m, &[]);
    load(&mut f, &seedqr());
    f.step(home_button(), &mut Live);
    load(&mut f, corpus!("seedqr/abandon12.standard"));
    f.step(home_button(), &mut Live);
    index_typed(&mut f);
    delete_first(&mut f, 1_000_000);
    assert_eq!(f.seed_count(), 1);
    assert!(f.keeps_index(), "a seed is still held");
    assert!(f.holds_secret());
}
