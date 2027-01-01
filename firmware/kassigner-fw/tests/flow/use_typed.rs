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

//! USE THIS PASSPHRASE? and USE THIS PASSWORD?: what was typed the same twice
//! is shown before the seed is stored or the file sealed. The same mistake made
//! twice matches: only reading it shows it.

use super::*;
use crate::landing::at_passphrase;
use crate::touch_fails::{Loop, FILTER};
use crate::typed_parts::password;
use kassigner_fw::flow::Typing;

/// With a space at the end, which no screen but the count shows.
const PASSPHRASE: &[u8] = b"kas ";
const PASSWORD: &[u8] = b"Correct-Horse-9 ";

/// Up to the first keyboard of a passphrase, or of a new password.
fn at_first(m: &mut Memory, of_password: bool) -> Flow<'_, 6> {
    if of_password {
        let mut f = booted(m, &[]);
        password(&mut f);
        return f;
    }
    at_passphrase(m)
}

/// `text` typed on the keyboard up, and OK, twice: the question, with the text
/// whole for the drawing and in nothing a console prints.
fn at_use(f: &mut Flow<'_, 6>, of_password: bool, text: &[u8]) {
    let mut out = None;
    for _ in 0..2 {
        type_on(f, text);
        out = Some(press(f, keyboard::Key::Ok));
    }
    let screen = out.expect("typed twice").screen;
    let asks = Screen::UseTyped {
        password: of_password,
    };
    assert_eq!(screen, asks, "asked before it is used");
    assert!(screen.shows_secret());
    assert_eq!(f.typed().0.as_bytes(), text, "as typed, its spaces too");
}

fn text_of(of_password: bool) -> &'static [u8] {
    if of_password {
        PASSWORD
    } else {
        PASSPHRASE
    }
}

fn ok() -> Event<'static> {
    answer(dialog::Target::Accept)
}
fn edit() -> Event<'static> {
    answer(dialog::Target::Cancel)
}

/// **OK stores the seed under the passphrase shown**, its last space with it,
/// and nothing is stored before.
#[test]
fn ok_stores_the_seed_under_what_was_shown() {
    let mut m = Memory::new();
    let mut f = at_first(&mut m, false);
    at_use(&mut f, false, PASSPHRASE);
    assert_eq!(f.seed_count(), 0, "not before it is answered");
    read(&mut f);
    f.touch(ok());
    assert!(matches!(f.state(), State::Opening { .. }));
    assert_eq!(f.typed(), ("", 0));
    opened(&mut f);
    assert!(f.seed(0).expect("stored").passphrase);
    let slot = Slot::mnemonic(mnemonic(), PASSPHRASE).unwrap();
    let mut scratch = vec![0; bip39::scratch_for(PASSPHRASE.len())];
    let wallet = Wallet::open(&slot, &mut scratch).unwrap();
    assert_eq!(
        f.fingerprint(),
        Some(wallet.fingerprint()),
        "spaces and all"
    );
}

/// **OK seals the backup under the password shown**, its last space with it,
/// and nothing is sealed before.
#[test]
fn ok_seals_the_backup_under_what_was_shown() {
    use kassigner_crypto::backup::open_slot;
    let mut sd = card_with(&[]);
    let mut m = Memory::new();
    let mut f = at_first(&mut m, true);
    at_use(&mut f, true, PASSWORD);
    read(&mut f);
    let out = f.touch(ok());
    assert!(matches!(out.screen, Screen::BackupSealing { done: 0, .. }));
    assert_eq!(f.typed(), ("", 0));
    while matches!(f.state(), State::BackupSealing { .. }) {
        first_tick(&mut f);
    }
    let name = f.card_request().name;
    run_job(&mut f, &mut sd, Job::Write);
    let file = on_card(&mut sd, &name);
    assert!(open_slot(&file, PASSWORD, b"", None).is_ok());
    let trimmed = PASSWORD.trim_ascii();
    assert!(open_slot(&file, trimmed, b"", None).is_err(), "not trimmed");
}

/// **EDIT and Back are the first entry again, the text on it**, for both. From
/// there it is typed again, and asked about again.
#[test]
fn edit_and_back_keep_the_text() {
    for of_password in [false, true] {
        let first = if of_password {
            State::BackupPassword {
                page: 0,
                again: false,
            }
        } else {
            State::Passphrase { page: 0 }
        };
        let text = text_of(of_password);
        for tap in [edit(), back_button()] {
            let mut m = Memory::new();
            let mut f = at_first(&mut m, of_password);
            let seeds = f.seed_count();
            at_use(&mut f, of_password, text);
            read(&mut f);
            let out = f.touch(tap);
            assert_eq!((f.state(), out.command), (first, None));
            assert_eq!(f.typed().0.as_bytes(), text, "kept");
            assert_eq!(f.seed_count(), seeds);

            // One character more, typed twice as any.
            type_on(&mut f, b"x");
            press(&mut f, keyboard::Key::Ok);
            assert_eq!(f.typed(), ("", 0), "again from an empty line");
            let longer = [text, b"x"].concat();
            type_on(&mut f, &longer);
            press(&mut f, keyboard::Key::Ok);
            let password = of_password;
            assert_eq!(f.state(), State::UseTyped { password });
            assert_eq!(f.typed().0.as_bytes(), longer);
        }
    }
}

/// **A finger that slides from one answer to the other gives neither**, for
/// both.
#[test]
fn a_slide_between_the_answers_gives_neither() {
    for of_password in [false, true] {
        let mut m = Memory::new();
        let mut f = at_first(&mut m, of_password);
        at_use(&mut f, of_password, text_of(of_password));
        read(&mut f);
        let asks = f.state();
        for (from, to) in [(edit(), ok()), (ok(), edit())] {
            slide(&mut f, point(from), point(to));
            assert_eq!(f.state(), asks, "{of_password}");
        }
    }
}

/// **Home leaves as it does from the keyboard**, with nothing stored, sealed or
/// kept, for both.
#[test]
fn home_leaves_as_from_the_keyboard() {
    for of_password in [false, true] {
        let mut m = Memory::new();
        let mut f = at_first(&mut m, of_password);
        type_on(&mut f, text_of(of_password));
        f.touch(home_button());
        let from_keyboard = (f.state(), f.seed_count(), f.holds_secret());

        let mut m = Memory::new();
        let mut f = at_first(&mut m, of_password);
        at_use(&mut f, of_password, text_of(of_password));
        read(&mut f);
        let out = f.touch(home_button());
        assert_eq!(
            (f.state(), f.seed_count(), f.holds_secret()),
            from_keyboard,
            "{of_password}"
        );
        assert_eq!((f.typed(), out.command), (("", 0), None));
    }
}

/// **A double tap on OK does not answer the question**, where the keyboard's OK
/// and the question's overlap: for both, right after it, a pass later and until
/// its half second is over. Nor does any other place. Then it answers.
#[test]
fn a_double_tap_on_ok_does_not_answer_it() {
    let accept = dialog::zone(SCALE, dialog::Target::Accept).unwrap();
    for of_password in [false, true] {
        let mut m = Memory::new();
        let mut f = at_first(&mut m, of_password);
        let seeds = f.seed_count();
        let text = text_of(of_password);
        type_on(&mut f, text);
        press(&mut f, keyboard::Key::Ok);
        type_on(&mut f, text);
        let mode = Typing::Passphrase.mode(f.typed_full());
        let key = keyboard::Target::Key(keyboard::Key::Ok);
        let on_ok = keyboard::zone_in(SCALE, keyboard_page(&f), mode, key).unwrap();
        let (x, y) = (on_ok.x.max(accept.x), on_ok.y.max(accept.y));
        assert!(on_ok.contains(x, y) && accept.contains(x, y));
        let twice = Event::Tap { x, y };
        // Time goes by on the keyboard: the question's is its own.
        let now_us = f.now_us() + 3 * SETTLE_US;
        f.step(Event::Tick { now_us }, &mut Live);

        f.touch(twice);
        let asks = State::UseTyped {
            password: of_password,
        };
        for after_us in [None, Some(0), Some(100_000), Some(SETTLE_US - 100_001)] {
            if let Some(after_us) = after_us {
                let now_us = f.now_us() + after_us;
                f.step(Event::Tick { now_us }, &mut Live);
            }
            for at in [twice, ok(), edit(), back_button(), home_button()] {
                let out = f.touch(at);
                assert_eq!((f.state(), out.command), (asks, None), "{after_us:?}");
                assert_eq!(f.typed().0.as_bytes(), text);
                assert_eq!(f.seed_count(), seeds);
            }
        }
        let now_us = f.now_us() + 1;
        f.step(Event::Tick { now_us }, &mut Live);
        f.touch(twice);
        let goes_on = if of_password {
            matches!(f.state(), State::BackupSealing { done: 0 })
        } else {
            matches!(f.state(), State::Opening { .. })
        };
        assert!(goes_on, "the first tap after it: {:?}", f.state());
    }
}

/// **A key the touch filter drops in both entries shows on the question**: the
/// two match, and the text there is the shorter one, the one that would be used.
#[test]
fn a_key_dropped_twice_shows_on_the_question() {
    // The top half of k, in the filter's rows, tapped quickly.
    let k = keyboard::zone(SCALE, 0, keyboard::Target::Key(keyboard::Key::Char(b'k'))).unwrap();
    let high = (k.x + k.width / 2, k.y + 4);
    assert!(k.contains(high.0, high.1) && (FILTER.top..=FILTER.bottom).contains(&high.1));
    for (of_password, before, after, shown) in [
        (false, "", "aspa", "aspa"),
        (true, "Correct-Horse", "-9", "Correct-Horse-9"),
    ] {
        let mut m = Memory::new();
        let mut f = at_first(&mut m, of_password);
        assert!(f.touch_filter(), "on, as it starts");
        let mut l = Loop::new(&f, Loop::filtered());
        for _ in 0..2 {
            type_on(&mut f, before.as_bytes());
            while keyboard_page(&f) != 0 {
                press(&mut f, keyboard::Key::Page);
            }
            let typed = f.typed().0.len();
            l.tap(&mut f, high);
            assert_eq!(f.typed().0.len(), typed, "the filter drops it, as it is to");
            type_on(&mut f, after.as_bytes());
            press(&mut f, keyboard::Key::Ok);
        }
        let password = of_password;
        assert_eq!(f.state(), State::UseTyped { password });
        assert_eq!(f.typed().0, shown);
    }
}
