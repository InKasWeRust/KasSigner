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

//! Keyboards, number pads and Dice Seed take the target the finger landed on,
//! wherever it lifts.

use super::*;
use kassigner_fw::ui::{dice, keypad};

/// Where the `page` keyboard's `k` is.
fn at(page: u8, k: keyboard::Key) -> (u16, u16) {
    point(key(page, k))
}

/// A letter on the first page of a keyboard.
fn letter(c: u8) -> (u16, u16) {
    at(0, keyboard::Key::Char(c))
}

/// Where the keypad's `k` is.
fn digit(k: keypad::Key) -> (u16, u16) {
    point(tap_in(
        keypad::zone(SCALE, keypad::Target::Key(k)).expect("on the keypad"),
    ))
}

/// A point of the panel `hits` finds nothing under.
fn bare(hits: impl Fn(u16, u16) -> bool) -> (u16, u16) {
    (0..SIZE.height)
        .flat_map(|y| (0..SIZE.width).map(move |x| (x, y)))
        .find(|&(x, y)| !hits(x, y))
        .expect("a point off the keys")
}

/// A scanned seed waiting for its passphrase.
pub(crate) fn at_passphrase(m: &mut Memory) -> Flow<'_, 6> {
    let mut f = booted(m, &[]);
    f.step(scan(), &mut Live);
    f.step(Event::Code(&seedqr()), &mut Live);
    f.touch(answer(dialog::Target::Accept));
    assert_eq!(f.state(), State::Passphrase { page: 0 });
    f
}

/// **The passphrase keyboard types the key the finger landed on**, not the
/// one it lifts on, once and only when it lifts: letters, Space, the arrows,
/// Delete, the page key, OK, Back and Home alike.
#[test]
fn the_passphrase_keyboard_takes_the_key_landed_on() {
    use keyboard::Key;
    let mut m = Memory::new();
    let mut f = at_passphrase(&mut m);

    // Nothing until the lift, then once.
    let ((x, y), to) = (letter(b'a'), letter(b'l'));
    f.step(Event::Press { x, y }, &mut Live);
    f.step(Event::Drag { x: to.0, y: to.1 }, &mut Live);
    assert_eq!(f.typed(), ("", 0), "a finger still down types nothing");
    f.step(Event::Tap { x: to.0, y: to.1 }, &mut Live);
    assert_eq!(f.typed(), ("a", 1), "down on a, up on l");

    slide(&mut f, letter(b's'), at(0, Key::Delete));
    assert_eq!(f.typed(), ("as", 2), "down on s, up on Delete");
    slide(&mut f, at(0, Key::Delete), letter(b'l'));
    assert_eq!(f.typed(), ("a", 1), "down on Delete, up on l");
    slide(&mut f, at(0, Key::Space), letter(b'l'));
    assert_eq!(f.typed(), ("a ", 2), "down on Space, up on l");
    slide(&mut f, at(0, Key::Left), letter(b'l'));
    assert_eq!(f.typed(), ("a ", 1), "down on Left, up on l");
    slide(&mut f, at(0, Key::Right), letter(b'l'));
    assert_eq!(f.typed(), ("a ", 2), "down on Right, up on l");
    slide(&mut f, letter(b'b'), at(0, Key::Ok));
    assert_eq!(f.state(), State::Passphrase { page: 0 }, "not OK");
    assert_eq!(f.typed(), ("a b", 3), "down on b, up on OK");
    slide(&mut f, at(0, Key::Page), letter(b'l'));
    assert_eq!(f.state(), State::Passphrase { page: 1 }, "down on the page");
    assert_eq!(f.typed(), ("a b", 3));

    // OK, lifted on a letter, on this page and the next keyboard.
    let on_page = at(1, Key::Char(b'A'));
    slide(&mut f, at(1, Key::Ok), on_page);
    assert_eq!(f.state(), State::PassphraseAgain { page: 1 });
    assert_eq!(f.typed(), ("", 0));
    slide(&mut f, on_page, at(1, Key::Delete));
    assert_eq!(f.typed(), ("A", 1), "the same on PASSPHRASE AGAIN");

    // Back and Home, lifted on a key; and a key, lifted on them.
    for button in [back_button(), home_button()] {
        let mut m = Memory::new();
        let mut f = at_passphrase(&mut m);
        slide(&mut f, letter(b'a'), point(button));
        assert_eq!(f.state(), State::Passphrase { page: 0 });
        assert_eq!(f.typed(), ("a", 1));
        slide(&mut f, point(button), letter(b'l'));
        assert_eq!(f.state(), State::Home);
        assert_eq!(f.seed_count(), 0);
    }
}

/// **The seed word keyboard too**, its suggestions included.
#[test]
fn the_word_keyboard_takes_the_target_landed_on() {
    use keyboard::Key;
    let word = |k| point(seed_tools::word_key(k));
    let chip = |i| {
        let mode = keyboard::Mode::Word {
            back: true,
            on: true,
            take: true,
            chips: 3,
        };
        point(tap_in(
            keyboard::zone_in(SCALE, 0, mode, keyboard::Target::Chip(i)).expect("a suggestion"),
        ))
    };
    let mut m = Memory::new();
    let mut f: Flow<'_, 6> = booted(&mut m, &[]);
    seed_tools::word_tool(&mut f, 2, 12);

    slide(&mut f, word(Key::Char(b'a')), word(Key::Char(b'l')));
    assert_eq!(f.typed().0, "a", "down on a, up on l");
    slide(&mut f, word(Key::Char(b'b')), word(Key::Delete));
    assert_eq!(f.typed().0, "ab", "down on b, up on Delete");
    slide(&mut f, word(Key::Delete), word(Key::Char(b'l')));
    assert_eq!(f.typed().0, "a", "down on Delete, up on l");
    slide(&mut f, word(Key::Char(b'b')), chip(0));
    assert_eq!(f.typed().0, "ab", "down on b, up on a suggestion");

    // ab: abandon, ability, able.
    let filled = |f: &mut Flow<'_, 6>| match f.step(Event::Tick { now_us: 1 }, &mut Live).screen {
        Screen::Words { pos, filled, .. } => (pos, filled),
        other => panic!("{other:?}"),
    };
    slide(&mut f, chip(1), chip(0));
    assert_eq!(filled(&mut f), (1, 1), "a suggestion taken");
    slide(&mut f, word(Key::Left), word(Key::Char(b'l')));
    assert_eq!(f.typed().0, "ability", "the one landed on");
    slide(&mut f, word(Key::Right), word(Key::Char(b'l')));
    assert_eq!(f.typed().0, "");

    for c in *b"zoo" {
        slide(&mut f, word(Key::Char(c)), word(Key::Char(b'l')));
    }
    slide(&mut f, word(Key::Ok), word(Key::Delete));
    assert_eq!(filled(&mut f), (2, 2), "down on OK, up on Delete");
}

/// **And a number pad**: a digit, C and GO.
#[test]
fn a_number_pad_takes_the_key_landed_on() {
    use kassigner_fw::ui::bip85;
    use kassigner_fw::ui::words::{count_zone, Target as Count};
    use keypad::Key;
    let mut m = Memory::new();
    let mut f: Flow<'_, 6> = seeded(&mut m);
    seed_tool(&mut f, 5);
    f.step(
        tap_in(count_zone(SCALE, Count::Words(12)).unwrap()),
        &mut Live,
    );
    let index = bip85::zone(SCALE, true, bip85::Target::Index).unwrap();
    f.step(tap_in(index), &mut Live);
    assert_eq!(f.state(), State::Bip85Index);

    let typed = |out: Output| match out.screen {
        Screen::Bip85Index { typed, len } => typed.0[..usize::from(len)].to_vec(),
        other => panic!("{other:?}"),
    };
    let (four, seven) = (digit(Key::Digit(4)), digit(Key::Digit(7)));
    assert_eq!(
        typed(slide(&mut f, four, seven)),
        b"4",
        "down on 4, up on 7"
    );
    let out = slide(&mut f, seven, digit(Key::Clear));
    assert_eq!(typed(out), b"47", "down on 7, up on C");
    assert_eq!(typed(slide(&mut f, digit(Key::Clear), four)), b"");
    assert_eq!(typed(slide(&mut f, four, digit(Key::Go))), b"4", "not GO");
    let off = bare(|x, y| keypad::target(SCALE, x, y).is_some());
    assert_eq!(typed(slide(&mut f, off, seven)), b"4", "down off the keys");
    let out = slide(&mut f, digit(Key::Go), seven);
    assert_eq!(
        out.screen,
        Screen::Bip85 {
            words: 12,
            index: Hidden(4)
        },
        "down on GO, up on 7"
    );
}

/// A unit on Dice Seed for 12 words, with no roll yet.
fn at_dice(m: &mut Memory) -> Flow<'_, 6> {
    use kassigner_fw::ui::words::{count_zone, Target as Count};
    let mut f = booted(m, &[]);
    seed_tool(&mut f, 1);
    let twelve = count_zone(SCALE, Count::Words(12)).unwrap();
    f.step(tap_in(twelve), &mut Live);
    assert_eq!(f.state(), State::Dice);
    f
}

/// Where the dice screen's face `v` is.
fn die(v: u8) -> (u16, u16) {
    point(seed_tools::on_dice(dice::Target::Face(v), 0))
}

/// **Dice Seed records the face the finger landed on**, not the one it lifts
/// on: every roll slid to another face, the words are the landed rolls'.
#[test]
fn dice_seed_records_the_face_landed_on() {
    use kassigner_crypto::seed::{from_dice, Words};
    let rolls = seed_tools::fair_rolls();
    let typed: Vec<u8> = rolls.iter().map(|r| b'0' + r).collect();
    let landed = from_dice(&typed, Words::Twelve).expect("these look like dice");
    let mut m = Memory::new();
    let mut f = at_dice(&mut m);
    for r in rolls {
        slide(&mut f, die(r), die(r % 6 + 1));
    }
    words_through(&mut f, &landed);
}

/// **Its Undo, Back and Home too**, and a face lifted on them is a roll.
#[test]
fn dice_seed_takes_undo_back_and_home_landed_on() {
    let rolled = |out: Output| match out.screen {
        Screen::Dice { rolled, .. } => rolled,
        other => panic!("{other:?}"),
    };
    let undo = point(seed_tools::on_dice(dice::Target::Undo, 1));
    let mut m = Memory::new();
    let mut f = at_dice(&mut m);
    slide(&mut f, die(1), die(1));
    assert_eq!(rolled(slide(&mut f, die(2), undo)), 2, "up on Undo");
    assert_eq!(rolled(slide(&mut f, undo, die(2))), 1, "down on Undo");
    for button in [back_button(), home_button()] {
        let mut m = Memory::new();
        let mut f = at_dice(&mut m);
        let out = slide(&mut f, die(1), point(button));
        assert_eq!(rolled(out), 1, "a face, up on a button");
        slide(&mut f, point(button), die(1));
        assert_ne!(f.state(), State::Dice, "left");
        assert!(!f.holds_secret(), "its rolls wiped");
    }
}

/// **A finger that lands off the keys types nothing**, whatever key it lifts
/// on; one that lands on a key and slides off the keys types it. A lift with
/// no press seen types the key under it, as before.
#[test]
fn landing_off_the_keys_types_nothing() {
    let mut m = Memory::new();
    let mut f = at_passphrase(&mut m);
    let mode = keyboard::Mode::Text { full: false };
    let off = bare(|x, y| keyboard::target(SCALE, 0, mode, x, y).is_some());
    for to in [
        letter(b'a'),
        at(0, keyboard::Key::Ok),
        at(0, keyboard::Key::Page),
        point(back_button()),
    ] {
        slide(&mut f, off, to);
        assert_eq!(f.state(), State::Passphrase { page: 0 }, "up at {to:?}");
        assert_eq!(f.typed(), ("", 0), "up at {to:?}");
    }
    slide(&mut f, letter(b'a'), off);
    assert_eq!(f.typed(), ("a", 1), "slid off the keys");
    f.step(key(0, keyboard::Key::Char(b'l')), &mut Live);
    assert_eq!(f.typed(), ("al", 2), "a lift with no press seen");
}

/// **A finger that went down on another screen types nothing** when it lifts
/// on a keyboard, though it landed where a key now is.
#[test]
fn a_finger_from_another_screen_types_nothing() {
    use kassigner_fw::ui::backup;
    // Down while the card is asked for a free name, up on FILENAME.
    let mut sd = card_with(&[]);
    let mut m = Memory::new();
    let mut f: Flow<'_, 6> = seeded(&mut m);
    f.step(card(2), &mut Live);
    f.step(item(&menu::TOOLS, 1), &mut Live);
    let export = backup::zone(SCALE, backup::Target::Export).unwrap();
    f.step(tap_in(export), &mut Live);
    f.step(item(&menu::EXPORT, 0), &mut Live);
    f.step(item(&menu::SEED_BACKUP, 2), &mut Live);
    let understand = backup::zone(SCALE, backup::Target::Understand).unwrap();
    f.step(tap_in(understand), &mut Live);
    assert_eq!(f.state(), State::CardBusy(Job::NextName));
    let (x, y) = at(0, keyboard::Key::Delete);
    f.step(Event::Press { x, y }, &mut Live);
    run_job(&mut f, &mut sd, Job::NextName);
    assert!(matches!(f.state(), State::BackupName { .. }));
    let name = f.typed().0.to_owned();
    assert!(!name.is_empty());
    f.step(Event::Tap { x, y }, &mut Live);
    assert_eq!(f.typed().0, name, "went down before the keyboard");
    f.touch(key(0, keyboard::Key::Delete));
    assert_eq!(f.typed().0, &name[..name.len() - 1], "the next one counts");
}

/// **No screen with a keyboard, a number pad or the dice is left out of the
/// rule**: those the signer draws one on, read from its source, are the ones
/// [`Screen::has_keys`] names. A new one goes there and here.
#[test]
fn every_screen_drawn_with_keys_takes_the_key_landed_on() {
    use kassigner_fw::flow::{Typing, WordsFor};
    use std::collections::BTreeSet;

    let field = kassigner_fw::text::Typed::<64>::new().field();
    let (typed, len) = (Hidden([0; 5]), 0);
    let named: BTreeSet<String> = [
        Screen::Keyboard {
            typing: Typing::Passphrase,
            page: 0,
            field,
        },
        Screen::Words {
            action: WordsFor::Import,
            pos: 0,
            of: 12,
            filled: 0,
            field,
            invalid: false,
        },
        Screen::AddressIndex { typed, len },
        Screen::AccountNumber { typed, len },
        Screen::Bip85Index { typed, len },
        Screen::Dice {
            rolled: 0,
            target: 99,
        },
    ]
    .iter()
    .map(|s| {
        assert!(s.has_keys(), "{s:?}");
        let name = format!("{s:?}");
        name.split(' ').next().unwrap().to_owned()
    })
    .collect();

    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../kassigner-signer/src/device/drawing.rs"
    );
    let source = std::fs::read_to_string(path).expect("the signer's drawing");
    // Each match arm on a screen starts with its name; the last one seen is
    // the one a keyboard is drawn in.
    let mut arm = "";
    let mut drawn = BTreeSet::new();
    for line in source.lines().map(str::trim_start) {
        if let Some(rest) = line.strip_prefix("Screen::") {
            arm = rest
                .split(|c: char| !c.is_ascii_alphanumeric())
                .next()
                .unwrap();
        }
        if ["keyboard::draw(", "keypad::draw(", "dice::draw("]
            .iter()
            .any(|call| line.starts_with(call))
        {
            drawn.insert(arm.to_owned());
        }
    }
    assert_eq!(drawn, named);
}
