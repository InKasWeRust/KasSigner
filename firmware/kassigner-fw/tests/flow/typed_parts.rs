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

//! A key on a keyboard or a number pad redraws only what it changed, and the
//! panel is then as if the whole screen had been drawn.
//!
//! No test on a computer builds the signer's drawing, so [`Unit`] does here
//! what it does, with the same three answers: whether the keyboard is another
//! ([`Screen::another_keyboard`]), where what is typed is drawn
//! ([`keyboard::line_area`], [`keypad::field_area`]) and which keys turned on
//! or off ([`keyboard::turned`]).

use core::mem::discriminant;

use kassigner_fw::ui::band::{render, Band};
use kassigner_fw::ui::color::BACKGROUND;
use kassigner_fw::ui::scale::{Kit, LARGE, SMALL};
use kassigner_fw::ui::{backup, keypad, words};
use kassigner_hal::display::{Backlight, Display, Error, Rect};
use keyboard::{Key, Mode, Note, Target};

use super::*;

/// Every panel a unit has: the S3 boards' and the P4's.
const PANELS: [(Size, &Kit); 2] = [(Size::new(320, 240), &SMALL), (Size::new(480, 320), &LARGE)];

/// A panel that is a buffer and counts the pixels sent to it.
struct Panel {
    size: Size,
    px: Vec<u16>,
    sent: usize,
}

impl Panel {
    fn new(size: Size) -> Self {
        Self {
            size,
            px: vec![0x1234; usize::from(size.width) * usize::from(size.height)],
            sent: 0,
        }
    }
}

impl Display for Panel {
    fn size(&self) -> Size {
        self.size
    }

    fn blit(&mut self, rect: Rect, pixels: &[u16]) -> Result<(), Error> {
        self.check(rect, Some(pixels))?;
        self.sent += pixels.len();
        let across = usize::from(self.size.width);
        for (row, line) in pixels.chunks(usize::from(rect.width)).enumerate() {
            let at = (usize::from(rect.y) + row) * across + usize::from(rect.x);
            self.px[at..at + line.len()].copy_from_slice(line);
        }
        Ok(())
    }

    fn fill(&mut self, rect: Rect, color: u16) -> Result<(), Error> {
        self.blit(rect, &vec![color; rect.pixels()])
    }

    fn set_backlight(&mut self, _: Backlight) -> Result<(), Error> {
        Ok(())
    }
}

fn whole(size: Size) -> Zone {
    Zone::new(0, 0, size.width, size.height)
}

/// What a key redraws, to be made too small on purpose.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Part {
    Line,
    WordLine,
    Field,
    Keys,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Side {
    Left,
    Top,
    Right,
    Bottom,
}

/// A part to cut, on which side, by how many pixels.
type Cut = Option<(Part, Side, u16)>;

fn cut(cut: Cut, part: Part, z: Zone) -> Zone {
    let Zone {
        x,
        y,
        width: w,
        height: h,
    } = z;
    match cut {
        Some((p, side, by)) if p == part => match side {
            Side::Left => Zone::new(x + by, y, w - by, h),
            Side::Top => Zone::new(x, y + by, w, h - by),
            Side::Right => Zone::new(x, y, w - by, h),
            Side::Bottom => Zone::new(x, y, w, h - by),
        },
        _ => z,
    }
}

/// The screen on one panel, drawn as the signer draws it.
struct Unit {
    kit: &'static Kit,
    panel: Panel,
    shown: Option<Screen>,
    /// The keys as they were last drawn.
    mode: Option<Mode>,
    cut: Cut,
}

impl Unit {
    fn new((size, kit): (Size, &'static Kit), cut: Cut) -> Self {
        Self {
            kit,
            panel: Panel::new(size),
            shown: None,
            mode: None,
            cut,
        }
    }

    /// Draw `screen` if it changed: whole if it is another, else in parts.
    fn draw<const N: usize>(&mut self, f: &Flow<'_, N>, screen: Screen) {
        if self.shown == Some(screen) {
            return;
        }
        let fresh = self.shown.is_none_or(|was| {
            discriminant(&was) != discriminant(&screen) || screen.another_keyboard(&was)
        });
        self.shown = Some(screen);
        let scale = Scale::for_panel(self.panel.size);
        let was = self.mode.take();
        let now = mode_of(f, &screen);
        self.mode = now.map(|(_, mode)| mode);
        let areas = match (was, now) {
            _ if fresh => vec![whole(self.panel.size)],
            (Some(was), Some((page, mode))) => {
                let part = match mode {
                    Mode::Word { .. } => Part::WordLine,
                    _ => Part::Line,
                };
                let mut areas = vec![cut(self.cut, part, keyboard::line_area(scale, mode))];
                let turned = keyboard::turned(scale, page, was, mode);
                areas.extend(turned.map(|z| cut(self.cut, Part::Keys, z)));
                areas
            }
            _ => vec![cut(self.cut, Part::Field, keypad::field_area(scale))],
        };
        for z in areas {
            paint(&mut self.panel, self.kit, z, f, &screen);
        }
    }

    /// Where the panel is not as the whole screen drawn now, if anywhere.
    fn wrong<const N: usize>(&self, f: &Flow<'_, N>, screen: &Screen) -> Option<(usize, usize)> {
        let size = self.panel.size;
        let mut right = Panel::new(size);
        paint(&mut right, self.kit, whole(size), f, screen);
        let at = (0..right.px.len()).find(|&i| right.px[i] != self.panel.px[i])?;
        let across = usize::from(size.width);
        Some((at % across, at / across))
    }
}

/// The page and the keys of the keyboard `screen` is, if it is one.
fn mode_of<const N: usize>(f: &Flow<'_, N>, screen: &Screen) -> Option<(u8, Mode)> {
    match screen {
        Screen::Keyboard { typing, page, .. } => Some((*page, typing.mode(f.typed_full()))),
        Screen::Words { .. } => Some((0, f.word_line().0)),
        _ => None,
    }
}

/// `z` of `screen`, composed as the signer composes it.
fn paint<const N: usize>(panel: &mut Panel, kit: &Kit, z: Zone, f: &Flow<'_, N>, screen: &Screen) {
    let scale = Scale::for_panel(panel.size);
    let mut buf = vec![0u16; usize::from(panel.size.width) * 16];
    let area = Rect::new(z.x, z.y, z.width, z.height);
    render(panel, area, BACKGROUND, &mut buf, |b| {
        compose(b, scale, kit, f, screen);
    })
    .expect("on the panel");
}

fn compose<const N: usize>(
    b: &mut Band<'_>,
    scale: Scale,
    kit: &Kit,
    f: &Flow<'_, N>,
    screen: &Screen,
) {
    let mut pad = |title, typed: &Hidden<[u8; 5]>, len: &u8, hint| {
        let typed = core::str::from_utf8(&typed.0[..usize::from(*len)]).unwrap();
        keypad::draw(b, scale, kit, title, typed, hint);
    };
    let (text, cursor) = f.typed();
    match screen {
        Screen::Keyboard { typing, page, .. } => {
            let line = keyboard::Line {
                text,
                cursor,
                note: f.keyboard_note(),
                mode: typing.mode(f.typed_full()),
                word: None,
            };
            keyboard::draw(b, scale, kit, typing.title(), *page, line);
        }
        Screen::Words {
            action, pos, of, ..
        } => {
            let mut title = [0u8; 24];
            let title = words::title(&mut title, action.heading(), *pos, *of);
            let (mode, word) = f.word_line();
            let line = keyboard::Line {
                text,
                cursor,
                note: None,
                mode,
                word: Some(word),
            };
            keyboard::draw(b, scale, kit, title, 0, line);
        }
        Screen::AddressIndex { typed, len } => {
            pad(keypad::ADDRESS_TITLE, typed, len, keypad::HINT);
        }
        Screen::AccountNumber { typed, len } => {
            pad(keypad::ACCOUNT_TITLE, typed, len, keypad::ACCOUNT_HINT);
        }
        Screen::Bip85Index { typed, len } => {
            pad(keypad::CHILD_TITLE, typed, len, keypad::HINT);
        }
        other => panic!("no keys on {other:?}"),
    }
}

/// A flow with a keyboard or a number pad up, and a unit of each panel size
/// showing it.
struct Bench<'f, 'b> {
    f: &'f mut Flow<'b, 6>,
    units: Vec<Unit>,
    /// The first place a panel was not as the whole screen, and after what.
    wrong: Option<String>,
}

impl<'f, 'b> Bench<'f, 'b> {
    fn new(f: &'f mut Flow<'b, 6>, cut: Cut) -> Self {
        let units = PANELS.into_iter().map(|p| Unit::new(p, cut)).collect();
        let mut bench = Self {
            f,
            units,
            wrong: None,
        };
        let screen = bench.screen();
        bench.draw(screen, "coming up");
        bench
    }

    /// The screen up, by a tick that changes nothing.
    fn screen(&mut self) -> Screen {
        let now_us = self.f.now_us();
        self.f.step(Event::Tick { now_us }, &mut Live).screen
    }

    fn draw(&mut self, screen: Screen, after: &str) {
        for unit in &mut self.units {
            unit.draw(self.f, screen);
            if self.wrong.is_none() {
                self.wrong = unit.wrong(self.f, &screen).map(|at| {
                    let size = unit.panel.size;
                    format!("{at:?} of {size:?} after {after}, on {screen:?}")
                });
            }
        }
    }

    /// Tap one key, dimmed or not. False once the keyboard is left.
    fn tap(&mut self, target: Target) -> bool {
        let screen = self.screen();
        let (page, mode) = mode_of(self.f, &screen).expect("a keyboard");
        let zone = keyboard::zone_in(SCALE, page, mode, target)
            .unwrap_or_else(|| panic!("{target:?} is not on page {page}"));
        let out = self.f.step(tap_in(zone), &mut Live);
        if out.screen.has_keys() {
            self.draw(out.screen, &format!("{target:?}"));
        }
        out.screen.has_keys()
    }

    fn press(&mut self, k: Key, times: usize) {
        for _ in 0..times {
            assert!(self.tap(Target::Key(k)), "{k:?} left the keyboard");
        }
    }

    /// Type `text`, turning pages as needed.
    fn text(&mut self, text: &[u8]) {
        for &c in text {
            if c == b' ' {
                self.press(Key::Space, 1);
                continue;
            }
            while let Screen::Keyboard { page, .. } = self.screen() {
                if keyboard::keys(page).any(|k| k == Key::Char(c)) {
                    break;
                }
                self.press(Key::Page, 1);
            }
            self.press(Key::Char(c), 1);
        }
    }

    fn digits(&mut self, keys: &[keypad::Key]) {
        for &k in keys {
            let zone = keypad::zone(SCALE, keypad::Target::Key(k)).unwrap();
            let out = self.f.step(tap_in(zone), &mut Live);
            self.draw(out.screen, &format!("{k:?}"));
        }
    }

    fn note(&self) -> Option<Note> {
        self.f.keyboard_note()
    }
}

/// A scanned seed waiting for its passphrase.
fn passphrase(f: &mut Flow<'_, 6>) {
    f.step(scan(), &mut Live);
    f.step(Event::Code(&seedqr()), &mut Live);
    f.touch(answer(dialog::Target::Accept));
    assert_eq!(f.state(), State::Passphrase { page: 0 });
}

/// A seed in use, at the home grid.
fn with_seed(f: &mut Flow<'_, 6>) {
    load(f, &seedqr());
    f.step(home_button(), &mut Live);
}

/// A seed's backup being named.
fn file_name(f: &mut Flow<'_, 6>) {
    with_seed(f);
    f.step(card(2), &mut Live);
    f.step(item(&menu::TOOLS, 1), &mut Live);
    let export = backup::zone(SCALE, backup::Target::Export).unwrap();
    f.step(tap_in(export), &mut Live);
    f.step(item(&menu::EXPORT, 0), &mut Live);
    f.step(item(&menu::SEED_BACKUP, 2), &mut Live);
    let understand = backup::zone(SCALE, backup::Target::Understand).unwrap();
    f.step(tap_in(understand), &mut Live);
    run_job(f, &mut card_with(&[]), Job::NextName);
    assert!(matches!(f.state(), State::BackupName { .. }));
}

/// Its password.
pub(crate) fn password(f: &mut Flow<'_, 6>) {
    file_name(f);
    press(f, Key::Ok);
    f.step(Event::Card(Outcome::Exists(false)), &mut Live);
    encrypt_yes(f);
    assert!(matches!(f.state(), State::BackupPassword { .. }));
}

fn raw_key(f: &mut Flow<'_, 6>) {
    raw_key_keyboard(f);
    assert_eq!(f.state(), State::RawKey);
}

fn message(f: &mut Flow<'_, 6>) {
    with_seed(f);
    sign_message(f, 0);
    assert!(matches!(f.state(), State::MessageType { .. }));
}

fn import_words(f: &mut Flow<'_, 6>) {
    seed_tools::word_tool(f, 2, 12);
    assert!(matches!(f.state(), State::Words { .. }));
}

fn address_index(f: &mut Flow<'_, 6>) {
    use kassigner_fw::ui::address;
    with_seed(f);
    seed_tool(f, 3);
    let index = address::zone(SCALE, false, true, address::Target::Index).unwrap();
    f.step(tap_in(index), &mut Live);
    assert_eq!(f.state(), State::AddressIndex);
}

fn account_number(f: &mut Flow<'_, 6>) {
    with_seed(f);
    signing_keys::signing_key(f, 2);
    assert_eq!(f.state(), State::AccountNumber);
}

fn child_index(f: &mut Flow<'_, 6>) {
    use kassigner_fw::ui::bip85;
    with_seed(f);
    seed_tool(f, 5);
    let twelve = words::count_zone(SCALE, words::Target::Words(12)).unwrap();
    f.step(tap_in(twelve), &mut Live);
    let index = bip85::zone(SCALE, true, bip85::Target::Index).unwrap();
    f.step(tap_in(index), &mut Live);
    assert_eq!(f.state(), State::Bip85Index);
}

/// The keys that do nothing on an empty line.
const IDLE_ON_EMPTY: [Key; 3] = [Key::Delete, Key::Left, Key::Right];

/// A passphrase: every character, the line edited at every place, full, longer
/// than fits, emptied, and typed again wrong.
fn a_passphrase(b: &mut Bench<'_, '_>) {
    for k in IDLE_ON_EMPTY {
        b.press(k, 1);
    }
    // A letter put in the middle and one taken from it.
    b.text(b"bd");
    b.press(Key::Left, 1);
    b.text(b"c a");
    b.press(Key::Delete, 2);
    b.press(Key::Right, 2);
    b.press(Key::Page, 4);
    b.press(Key::Delete, 4);
    // Every character there is, at both ends of what fits.
    let all: Vec<u8> = (b' '..=b'~').collect();
    for some in all.chunks(20) {
        b.text(some);
        b.press(Key::Left, 20);
        b.press(Key::Right, 20);
        b.press(Key::Delete, 20);
    }
    // Full, the keys that type turning off; a tap on one does nothing. Then
    // the arrows along a line longer than fits, and the keys on again.
    b.text(&[b'W'; 63]);
    assert!(!b.f.typed_full());
    b.text(b"g");
    assert!(b.f.typed_full());
    b.press(Key::Char(b'g'), 1);
    b.press(Key::Space, 1);
    b.press(Key::Left, 65);
    b.press(Key::Right, 30);
    b.press(Key::Delete, 1);
    assert!(!b.f.typed_full());
    b.press(Key::Right, 40);
    b.press(Key::Delete, 64);
    assert_eq!(b.f.typed(), ("", 0));
    // Typed again wrong, from full to an empty line and back.
    for first in [&[b'q'; 64][..], b"q"] {
        b.text(first);
        b.press(Key::Ok, 1);
        assert!(matches!(b.f.state(), State::PassphraseAgain { .. }));
        assert_eq!(b.note(), Some(Note::Again));
        b.press(Key::Delete, 1);
        b.text(b"p");
        b.press(Key::Ok, 1);
        for k in IDLE_ON_EMPTY {
            assert!(matches!(b.f.state(), State::Passphrase { .. }));
            assert!(b.f.typed().0.is_empty());
            b.press(k, 1);
        }
        b.text(b"q");
        assert_eq!(b.note(), Some(Note::Count { used: 1, of: 64 }));
        b.press(Key::Delete, 1);
    }
}

/// A backup's password: every rating, the count once full, and no match.
fn a_password(b: &mut Bench<'_, '_>) {
    b.text(&[b'a'; 12]);
    let mut notes = vec![b.note().unwrap()];
    b.press(Key::Delete, 12);
    for c in b"Correct1Horse and some more words 4 Staples, one by one, all" {
        b.text(&[*c]);
        notes.extend(b.note());
    }
    for note in [
        Note::TooShort,
        Note::Weak,
        Note::Fair,
        Note::Good,
        Note::Strong,
    ] {
        assert!(notes.contains(&note), "{note:?}");
    }
    b.text(&[b'm'; 4]);
    assert_eq!(b.note(), Some(Note::Count { used: 64, of: 64 }));
    b.press(Key::Char(b'm'), 1);
    b.press(Key::Ok, 1);
    assert_eq!(b.note(), Some(Note::Again));
    b.text(b"other");
    b.press(Key::Ok, 1);
    assert_eq!(b.note(), Some(Note::NoMatch));
    // OK too: nothing typed is no password.
    for k in [Key::Ok, Key::Delete, Key::Left, Key::Right] {
        b.press(k, 1);
    }
    b.text(b"o");
    assert_eq!(b.note(), Some(Note::TooShort));
}

/// A file name: eight characters, its keys then off.
fn a_name(b: &mut Bench<'_, '_>) {
    b.press(Key::Delete, 9);
    for k in IDLE_ON_EMPTY {
        b.press(k, 1);
    }
    b.text(b"Wg3wWWWW");
    assert!(b.f.typed_full());
    b.press(Key::Page, 4);
    b.press(Key::Left, 9);
    b.press(Key::Right, 3);
    b.press(Key::Delete, 1);
    assert!(!b.f.typed_full());
    b.press(Key::Page, 2);
}

/// A private key in hex: OK on only once it is complete, the digits off.
fn a_raw_key(b: &mut Bench<'_, '_>) {
    let hex: Vec<u8> = b"0123456789ABCDEF".repeat(4);
    b.text(&hex[..63]);
    // Not complete: OK does nothing.
    b.press(Key::Ok, 1);
    b.text(b"F");
    assert!(b.f.typed_full());
    b.press(Key::Char(b'A'), 1);
    b.press(Key::Left, 40);
    b.press(Key::Delete, 1);
    assert!(!b.f.typed_full());
    b.text(b"9");
    assert!(b.f.typed_full());
    b.press(Key::Right, 40);
    b.press(Key::Delete, 64);
}

fn a_message(b: &mut Bench<'_, '_>) {
    b.text(b"Pay |jug| (100) _now_");
    b.press(Key::Left, 21);
    b.text(b"@ ");
    b.press(Key::Delete, 3);
}

/// Seed words: suggestions, one word left and OK on, none; moving between
/// words; a phrase that fails its checksum, and that note going away.
fn seed_words(b: &mut Bench<'_, '_>) {
    let pos = |b: &mut Bench<'_, '_>| match b.screen() {
        Screen::Words { pos, .. } => pos,
        other => panic!("{other:?}"),
    };
    for k in [Key::Delete, Key::Ok, Key::Left, Key::Right] {
        b.press(k, 1);
    }
    b.text(b"ab");
    assert!(b.tap(Target::Chip(1)));
    assert_eq!(pos(b), 1, "a suggestion taken");
    // Three long suggestions; then one word left; then no word at all.
    b.text(b"st");
    b.press(Key::Delete, 2);
    b.text(b"aban");
    b.press(Key::Delete, 1);
    b.text(b"n");
    b.text(b"x");
    b.press(Key::Delete, 1);
    b.press(Key::Ok, 1);
    assert_eq!(pos(b), 2);
    b.text(b"qqqqqqqqq");
    b.press(Key::Left, 1);
    b.press(Key::Left, 2);
    assert_eq!(pos(b), 0);
    b.press(Key::Delete, 1);
    b.press(Key::Right, 2);
    assert_eq!(pos(b), 2);
    // The rest, the last word breaking the checksum: said, and gone with
    // the next key.
    for _ in 2..12 {
        b.text(b"zoo");
        b.press(Key::Ok, 1);
    }
    let invalid = |b: &mut Bench<'_, '_>| match b.screen() {
        Screen::Words { pos, invalid, .. } => (pos, invalid),
        other => panic!("{other:?}"),
    };
    // Right goes nowhere from the last place.
    b.press(Key::Right, 1);
    for (key, back) in [
        (Key::Delete, Key::Char(b'o')),
        (Key::Char(b'x'), Key::Delete),
    ] {
        assert_eq!(invalid(b), (11, true));
        b.press(key, 1);
        assert_eq!(invalid(b), (11, false), "{key:?}");
        b.press(back, 1);
        b.press(Key::Ok, 1);
    }
    b.press(Key::Left, 11);
}

/// A number pad: empty, one digit to five, one more that does nothing, C.
fn a_number(b: &mut Bench<'_, '_>) {
    use keypad::Key::{Clear, Digit};
    b.digits(&[Clear]);
    for d in 0..10 {
        b.digits(&[Digit(d), Digit(9 - d)]);
        b.digits(&[Clear]);
    }
    b.digits(&[Digit(8); 6]);
    b.digits(&[Clear, Digit(4)]);
}

/// Two hundred keys picked at random, any the keyboard has, until one
/// leaves it.
fn at_random(b: &mut Bench<'_, '_>) {
    let mut at = 0x2545_F491u32;
    let mut pick = |n: usize| {
        at ^= at << 13;
        at ^= at >> 17;
        at ^= at << 5;
        at as usize % n
    };
    for _ in 0..200 {
        let screen = b.screen();
        if !screen.has_keys() {
            return;
        }
        let Some((page, mode)) = mode_of(b.f, &screen) else {
            let key = pick(11) as u8;
            b.digits(&[match key {
                10 => keypad::Key::Clear,
                d => keypad::Key::Digit(d),
            }]);
            continue;
        };
        let mut targets: Vec<Target> = keyboard::keys(page).map(Target::Key).collect();
        targets.extend([Target::Key(Key::Delete); 6]);
        targets.extend([Target::Key(Key::Left); 3]);
        targets.extend((0..3).map(Target::Chip));
        targets.retain(|&t| keyboard::zone_in(SCALE, page, mode, t).is_some());
        if !b.tap(targets[pick(targets.len())]) {
            return;
        }
    }
}

type Setup = fn(&mut Flow<'_, 6>);
type Script = fn(&mut Bench<'_, '_>);

/// Every kind of keyboard and number pad, and what is typed on it.
const TYPED: [(&str, Setup, Script); 9] = [
    ("a passphrase", passphrase, a_passphrase),
    ("a backup's password", password, a_password),
    ("a file name", file_name, a_name),
    ("a raw key", raw_key, a_raw_key),
    ("a message", message, a_message),
    ("seed words", import_words, seed_words),
    ("an address's index", address_index, a_number),
    ("an account's number", account_number, a_number),
    ("a child's index", child_index, a_number),
];

/// Where a panel first went wrong with `script` typed after `setup`.
fn first_wrong(setup: Setup, script: Script, cut: Cut) -> Option<String> {
    let mut m = Memory::new();
    let mut f: Flow<'_, 6> = booted(&mut m, &[]);
    setup(&mut f);
    let mut b = Bench::new(&mut f, cut);
    script(&mut b);
    b.wrong
}

/// **After every key the panel, drawn in parts, is pixel for pixel the whole
/// screen**, on every panel size: each kind of keyboard and number pad, what
/// its line and its keys can do, and keys at random.
#[test]
fn a_key_redraws_all_it_changed() {
    for (name, setup, script) in TYPED {
        for (how, script) in [("typed", script), ("at random", at_random as Script)] {
            if let Some(wrong) = first_wrong(setup, script, None) {
                panic!("{name}, {how}: {wrong}");
            }
        }
    }
}

/// **An area made too small is caught**, at any one side: the line's and a
/// key's by a pixel or two, more than the blank there, and a number pad's
/// field once it cuts the digits.
#[test]
fn an_area_too_small_is_caught() {
    use Side::{Bottom, Left, Right, Top};
    let line = (passphrase as Setup, a_passphrase as Script);
    let word = (import_words as Setup, seed_words as Script);
    let pad = (address_index as Setup, a_number as Script);
    for (part, (setup, script), sides) in [
        (
            Part::Line,
            line,
            [(Left, 2), (Top, 1), (Right, 3), (Bottom, 1)],
        ),
        (
            Part::WordLine,
            word,
            [(Left, 3), (Top, 1), (Right, 1), (Bottom, 1)],
        ),
        (
            Part::Keys,
            line,
            [(Left, 1), (Top, 1), (Right, 1), (Bottom, 1)],
        ),
        (
            Part::Field,
            pad,
            [(Left, 80), (Top, 7), (Right, 80), (Bottom, 7)],
        ),
    ] {
        for (side, by) in sides {
            assert!(
                first_wrong(setup, script, Some((part, side, by))).is_some(),
                "{part:?}, {by} pixels off its {side:?}"
            );
        }
    }
}

/// **A letter sends only its line to the panel**, and the letter that fills
/// the line the keys it turns off too.
#[test]
fn a_letter_sends_only_what_it_changed() {
    let mut m = Memory::new();
    let mut f: Flow<'_, 6> = booted(&mut m, &[]);
    passphrase(&mut f);
    let mut b = Bench::new(&mut f, None);
    let sent = |b: &Bench<'_, '_>| [b.units[0].panel.sent, b.units[1].panel.sent];
    let all = PANELS.map(|(size, _)| usize::from(size.width) * usize::from(size.height));
    assert_eq!(sent(&b), all, "coming up");
    let mut before = all;
    let mut by = |b: &mut Bench<'_, '_>, k: Key| {
        b.press(k, 1);
        let now = sent(b);
        let by = [now[0] - before[0], now[1] - before[1]];
        before = now;
        by
    };
    let area = |z: Zone| usize::from(z.width) * usize::from(z.height);
    let mode = Mode::Text { full: false };
    let line = PANELS.map(|(size, _)| area(keyboard::line_area(Scale::for_panel(size), mode)));
    for _ in 0..63 {
        assert_eq!(by(&mut b, Key::Char(b'w')), line);
    }
    let full = PANELS.map(|(size, _)| {
        let scale = Scale::for_panel(size);
        keyboard::turned(scale, 0, mode, Mode::Text { full: true })
            .map(area)
            .sum::<usize>()
    });
    let last = by(&mut b, Key::Char(b'w'));
    assert_eq!(last, [line[0] + full[0], line[1] + full[1]]);
    println!("whole {all:?}, a letter {line:?}, the last {last:?}");
    assert_eq!(by(&mut b, Key::Page), all, "another page");
}
