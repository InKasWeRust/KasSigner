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

//! What a page says, compared with what it should: every text, number and
//! place written out here and drawn on its own, on both panel sizes. The
//! review's pages are in `reviews.rs`.
//!
//! [`fits`], [`targets`] and the other tests ask whether a page fits and
//! where it is touched; none of them would notice a page that says the wrong
//! address, word or verdict.
//!
//! [`fits`]: super::fits
//! [`targets`]: super::targets

use super::reviews::drawn;
use super::*;
use kassigner_fw::ui::chrome::card;
use kassigner_fw::ui::color::{
    CARD as FACE, CARD_EDGE, DANGER, GREEN_BUTTON, HINT, ORANGE, RED, RED_BUTTON, TEAL, TEXT_DIM,
};
use kassigner_fw::ui::font::Font;
use kassigner_fw::ui::gen::Icon;
use kassigner_fw::ui::scale::bounds;

/// A place on the design: x, y, width, height.
type At = (i32, i32, i32, i32);

/// The title's row, between the Back and Home pictures.
const TITLE: At = (36, 0, 248, 44);
/// Everything under it.
const UNDER: At = (0, 44, 320, 196);

/// What a page should show, drawn by hand.
struct Hand<'a, 'b> {
    band: &'a mut Band<'b>,
    scale: Scale,
    kit: &'static Kit,
}

impl Hand<'_, '_> {
    /// `text` centred on the design's column `x`, its baseline at row `y`.
    fn text_at(&mut self, font: &Font, x: i32, y: i32, ink: u16, text: &str) {
        let (x, y) = (self.scale.x(x), self.scale.y(y));
        self.band.text_centered(font, x, y, ink, text);
    }

    /// The same in the middle of the panel.
    fn text(&mut self, font: &Font, y: i32, ink: u16, text: &str) {
        self.text_at(font, 160, y, ink, text);
    }

    /// A page's title and the rule under it.
    fn title(&mut self, ink: u16, rule: u16, text: &str) {
        self.text(self.kit.header, 30, ink, text);
        self.rule(40, rule);
    }

    fn rule(&mut self, y: i32, color: u16) {
        let s = self.scale;
        self.band
            .fill(s.x(20), s.y(y), s.len(281), s.len(1).max(1), color);
    }

    /// A box with rounded corners and an edge.
    fn tile(&mut self, at: At, radius: i32, (face, edge): (u16, u16), thick: i32) {
        let z = self.scale.zone(at.0, at.1, at.2, at.3);
        card(self.band, z, self.scale.len(radius), face, edge, thick);
    }

    /// `text` in the middle of `at`, across and down.
    fn middle(&mut self, font: &Font, at: At, ink: u16, text: &str) {
        let (x, y, w, h) = bounds(self.scale.zone(at.0, at.1, at.2, at.3));
        let base = y + (h + i32::from(font.ascent)) / 2;
        self.band.text_centered(font, x + w / 2, base, ink, text);
    }

    /// A dialog's two answers: their labels, faces, edges and inks.
    fn answers(&mut self, left: (&str, u16, u16, u16), right: (&str, u16, u16, u16)) {
        for (x, (label, face, edge, ink)) in [(30, left), (170, right)] {
            self.tile((x, 185, 120, 40), 8, (face, edge), self.scale.len(2));
            let (mid, y) = (self.scale.x(x + 60), self.scale.y(185) + self.scale.len(27));
            self.band.text_centered(self.kit.title, mid, y, ink, label);
        }
    }

    /// An address's lines from the first one's baseline, 26 apart.
    fn lines(&mut self, first: i32, lines: &[&str]) {
        for (i, line) in lines.iter().enumerate() {
            self.text(self.kit.title, first + i as i32 * 26, TEXT, line);
        }
    }

    /// The same 24 apart and its ends teal, the five characters after
    /// `kaspa:` and the last five, as a savings card's page has them.
    fn lit_lines(&mut self, first: i32, lines: &[&str]) {
        let total: usize = lines.iter().map(|l| l.len()).sum();
        let mut at = 0;
        for (i, line) in lines.iter().enumerate() {
            let mut x = self.scale.x(160) - self.kit.title.width(line) / 2;
            let y = self.scale.y(first + i as i32 * 24);
            for c in line.chars() {
                let lit = (6..11).contains(&at) || at >= total - 5;
                let ink = if lit { TEAL } else { TEXT };
                x += self.band.text(self.kit.title, x, y, ink, &c.to_string());
                at += 1;
            }
        }
    }
}

/// Compare what `page` draws in each of `areas` with what `want` draws
/// there, on both panels. Something missing, wrong, moved, in another colour
/// or drawn besides fails.
fn says(
    what: &str,
    areas: &[At],
    page: impl Fn(&mut Band<'_>, Scale, &'static Kit),
    want: impl Fn(&mut Hand<'_, '_>),
) {
    for size in SIZES {
        let (scale, kit) = (Scale::for_panel(size), kit(size));
        for &(x, y, w, h) in areas {
            let area = (scale.x(x)..scale.x(x + w), scale.y(y)..scale.y(y + h));
            let page = drawn(size, &area, &|b| page(b, scale, kit));
            let want = drawn(size, &area, &|band| want(&mut Hand { band, scale, kit }));
            assert!(
                want.iter().any(|&p| p != BACKGROUND),
                "{what}: nothing to compare at {size:?}"
            );
            assert!(page == want, "{what}, in {:?}, at {size:?}", (x, y, w, h));
        }
    }
}

// ── Addresses and keys ──────────────────────────────────────────────────────

const ADDRESS_LINES: [&str; 3] = [
    "kaspa:qz20g2ugrrm629fnn",
    "vmfjpsjlx9zu2f2zj828wwp",
    "v9gvxcnajl0qs36s8hfkl",
];

/// The switch between the chains and the index under an address.
fn foot(h: &mut Hand<'_, '_>, change: bool, index: &str) {
    let (switch, at) = ((90, 176, 140, 28), (110, 210, 100, 28));
    let (face, ink, chain) = if change {
        (TEAL, BACKGROUND, "Change")
    } else {
        (FACE, TEAL, "Receive")
    };
    h.tile(switch, 6, (face, TEAL), 1);
    h.middle(h.kit.title, switch, ink, chain);
    h.tile(at, 6, (FACE, TEAL), 1);
    h.middle(h.kit.title, at, TEAL, index);
}

/// The address or key page: its title, all its lines, the chain and the
/// index, without the arrows beside the index.
const ADDRESS_AREAS: [At; 3] = [TITLE, (0, 44, 320, 162), (62, 206, 196, 34)];

/// **Address, KCC-3 Address and Address key say the whole text, its chain
/// and its index**; a raw key's one address, no chain and no index.
#[test]
fn an_address_page_draws_all_of_it_its_chain_and_its_index() {
    use kassigner_fw::ui::address;
    let key = "00112233445566778899aabbccddeeff0123456789abcdeffedcba9876543210";
    for change in [false, true] {
        let pick = |receive: &'static str, on_change: &'static str| {
            if change {
                on_change
            } else {
                receive
            }
        };
        says(
            "Address",
            &ADDRESS_AREAS,
            |b, s, k| address::draw(b, s, k, REVIEW_ADDRESS, change, 7, false),
            |h| {
                h.title(TEXT, TEAL, pick("RECEIVE #7", "CHANGE #7"));
                h.lines(90, &ADDRESS_LINES);
                foot(h, change, "#7");
            },
        );
        says(
            "KCC-3 Address",
            &ADDRESS_AREAS,
            |b, s, k| address::draw_kcc3(b, s, k, REVIEW_ADDRESS, change, 12),
            |h| {
                h.title(TEXT, TEAL, pick("KCC-3 RECEIVE #12", "KCC-3 CHANGE #12"));
                h.lines(90, &ADDRESS_LINES);
                foot(h, change, "#12");
            },
        );
        says(
            "Address key",
            &ADDRESS_AREAS,
            |b, s, k| address::draw_key(b, s, k, key, change, 7, false),
            |h| {
                h.title(TEXT, TEAL, pick("RECEIVE KEY #7", "CHANGE KEY #7"));
                h.lines(
                    90,
                    &[
                        "00112233445566778899aabbc",
                        "cddeeff0123456789abcdeffe",
                        "dcba9876543210",
                    ],
                );
                foot(h, change, "#7");
            },
        );
    }
    says(
        "a raw key's address",
        &[TITLE, UNDER],
        |b, s, k| address::draw(b, s, k, REVIEW_ADDRESS, false, 0, true),
        |h| {
            h.title(TEXT, TEAL, "ADDRESS");
            h.lines(105, &ADDRESS_LINES);
        },
    );
}

/// **Multisig Address says the whole address, the group's M of N and the
/// cosigner whose branch it is at.**
#[test]
fn a_groups_address_draws_all_of_it_and_the_group() {
    use kassigner_fw::ui::address;
    for change in [false, true] {
        says(
            "Multisig Address",
            &ADDRESS_AREAS,
            |b, s, k| address::draw_group(b, s, k, REVIEW_P2SH, (change, 7), (2, 3, 1)),
            |h| {
                let title = if change { "CHANGE #7" } else { "RECEIVE #7" };
                h.title(TEXT, TEAL, title);
                for (at, sign) in [((44, 46, 40, 28), "-"), ((236, 46, 40, 28), "+")] {
                    h.tile(at, 6, (FACE, ORANGE), 1);
                    h.middle(h.kit.title, at, ORANGE, sign);
                }
                h.middle(h.kit.body, (84, 46, 152, 28), ORANGE, "2-of-3, cosigner 1");
                h.lines(
                    106,
                    &[
                        "kaspa:prmr0h7fcx5z8n9aq",
                        "jt4lrx0f4tmy92u0ftck3sp",
                        "qtqka9833jepjqzv0u403",
                    ],
                );
                foot(h, change, "#7");
            },
        );
    }
}

/// **An extended key is shown to its last character** (BIP32's first test
/// vector).
#[test]
fn an_extended_key_is_drawn_whole() {
    use kassigner_fw::ui::address;
    const KEY: &str = "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKm\
PGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi";
    let (small, large) = (
        [
            "xprv9s21ZrQH143K3QTDL4LXw2F7",
            "HEK3wJUD2nW2nRk4stbPy6cq3jPP",
            "qjiChkVvvNKmPGJxWUtg6LnF5kej",
            "MRNNU3TGtRBeJgk33yuGBxrMPHi",
        ],
        [
            "xprv9s21ZrQH143K3QTDL4L",
            "Xw2F7HEK3wJUD2nW2nRk4st",
            "bPy6cq3jPPqjiChkVvvNKmP",
            "GJxWUtg6LnF5kejMRNNU3TG",
            "tRBeJgk33yuGBxrMPHi",
        ],
    );
    assert_eq!((small.concat(), large.concat()), (KEY.into(), KEY.into()));
    says(
        "an extended key",
        &[TITLE, UNDER],
        |b, s, k| address::draw_text(b, s, k, "XPRV MASTER", KEY),
        |h| {
            h.title(TEXT, TEAL, "XPRV MASTER");
            if h.scale.panel_width() == 320 {
                h.lines(92, &small);
            } else {
                h.lines(79, &large);
            }
        },
    );
}

// ── Seed words and seeds ────────────────────────────────────────────────────

/// What every page of one word has above it.
fn word_head(h: &mut Hand<'_, '_>, title: &str) {
    h.text(h.kit.header, 40, TEXT, title);
    let s = h.scale;
    h.band.fill(s.x(60), s.y(55), s.len(200), 1, TEAL);
}

/// Between the side columns, from the top to the foot.
const BETWEEN: At = (36, 0, 248, 240);

/// **A seed word is drawn under its own number**, counted from one, in the
/// title and over the word; the last word says which of the choices it is.
#[test]
fn a_seed_word_is_drawn_under_its_number() {
    for (place, of, title, number) in [
        (0, 12, "WORD 1/12", "#1"),
        (11, 12, "WORD 12/12", "#12"),
        (22, 24, "WORD 23/24", "#23"),
    ] {
        says(
            title,
            &[BETWEEN],
            |b, s, k| word_ui::show(b, s, k, place, of, "umbrella"),
            |h| {
                word_head(h, title);
                h.text(h.kit.title, 100, TEAL, number);
                h.text(h.kit.word, 135, TEXT, "umbrella");
                h.text(h.kit.hint, 210, HINT, "Write it down! Tap for next.");
            },
        );
    }
    says(
        "the last word",
        &[BETWEEN],
        |b, s, k| word_ui::last(b, s, k, 24, "umbrella", (4, 8)),
        |h| {
            word_head(h, "WORD 24/24");
            h.text(h.kit.title, 100, TEAL, "#24");
            h.text(h.kit.word, 135, TEXT, "umbrella");
            h.text(h.kit.body, 168, TEXT_DIM, "5 of 8");
            let ok = (110, 192, 100, 38);
            h.tile(ok, 5, (GREEN_BUTTON, GREEN_BUTTON), 1);
            h.middle(h.kit.title, ok, TEXT, "OK");
        },
    );
}

/// **The backup check asks for the place it means, and each word is drawn
/// where a tap takes it.**
#[test]
fn the_backup_check_draws_its_place_and_words_where_they_are_touched() {
    let words = ["abandon", "umbrella", "zoo", "midnight"];
    let at = [(25, 102), (165, 102), (25, 152), (165, 152)];
    says(
        "CHECK",
        &[BETWEEN, UNDER],
        |b, s, k| word_ui::check(b, s, k, (1, 3), 6, words, None),
        |h| {
            word_head(h, "CHECK 2/3");
            h.text(h.kit.title, 88, TEAL, "#7");
            for ((x, y), word) in at.into_iter().zip(words) {
                h.tile((x, y, 130, 42), 6, (FACE, CARD_EDGE), 1);
                h.middle(h.kit.title, (x, y, 130, 42), TEXT, word);
            }
            h.text(h.kit.hint, 216, HINT, "Tap the word your copy has there.");
        },
    );
    for size in SIZES {
        let scale = Scale::for_panel(size);
        for (i, (x, y)) in at.into_iter().enumerate() {
            let (x, y) = (scale.x(x + 65) as u16, scale.y(y + 21) as u16);
            assert_eq!(
                word_ui::check_target(scale, x, y),
                Some(word_ui::CheckTarget::Choice(i)),
                "at {size:?}"
            );
        }
    }
}

/// **A word being entered is drawn under its place**, counted from one.
#[test]
fn a_word_being_entered_says_its_place() {
    for (pos, of, want) in [
        (0, 12, "IMPORT 1/12"),
        (2, 12, "IMPORT 3/12"),
        (23, 24, "IMPORT 24/24"),
    ] {
        says(
            want,
            &[TITLE],
            |b, s, k| {
                let mut title = [0u8; 24];
                let title = word_ui::title(&mut title, "IMPORT", pos, of);
                keyboard::draw(b, s, k, title, 0, typed("", 0));
            },
            |h| {
                h.text(h.kit.header, 26, TEXT, want);
                h.rule(36, TEAL);
            },
        );
    }
}

/// **The grid view draws the code's own modules, each under its column's
/// number and beside its row's letter**, whichever part is in view. The code
/// is a 24-word Standard SeedQR; the modules are the encoder's, which other
/// tests read back.
#[test]
fn the_grid_view_draws_the_codes_modules_and_names_them() {
    use kassigner_fw::ui::seedqr;
    let digits: Vec<u8> = (0..96u32).map(|i| b'0' + (i * i % 7) as u8).collect();
    let code = kassigner_qr::encode::encode_numeric(&digits).unwrap();
    assert_eq!(code.size, 29);
    for ((x, y), title, columns, rows) in [
        (
            (15u8, 9u8),
            "Grid 16,10 of 29x29",
            ["16", "17", "18", "19", "20", "21", "22"],
            ["J", "K", "L", "M", "N", "O", "P"],
        ),
        (
            (22, 22),
            "Grid 23,23 of 29x29",
            ["23", "24", "25", "26", "27", "28", "29"],
            ["W", "X", "Y", "Z", "a'", "b'", "c'"],
        ),
    ] {
        let dark = |c: u8, r: u8| code.get(x + c, y + r);
        assert!(
            (0..7).any(|c| (0..7).any(|r| dark(c, r) != dark(r, c))),
            "a view that is its own mirror would hide a swap"
        );
        for size in SIZES {
            let (scale, kit) = (Scale::for_panel(size), kit(size));
            let mut panel = Panel::new(size.width, size.height);
            let mut buf = vec![0u16; size.pixels()];
            let area = whole(&panel);
            render(&mut panel, area, BACKGROUND, &mut buf, |b| {
                seedqr::draw(b, scale, kit, &code, (x, y));
            })
            .unwrap();
            for r in 0..7u8 {
                for c in 0..7u8 {
                    let px = scale.x(70 + 24 * i32::from(c) + 12) as u16;
                    let py = scale.y(38 + 24 * i32::from(r) + 12) as u16;
                    let want = if dark(c, r) { 0x0000 } else { 0xFFFF };
                    assert_eq!(panel.at(px, py), want, "{c},{r} from {x},{y} at {size:?}");
                }
            }
        }
        says(
            title,
            &[(50, 0, 220, 38), (50, 38, 20, 168)],
            |b, s, k| seedqr::draw(b, s, k, &code, (x, y)),
            |h| {
                h.text(h.kit.hint, 18, TEAL, title);
                for (i, column) in columns.into_iter().enumerate() {
                    h.text_at(h.kit.hint, 82 + 24 * i as i32, 35, TEAL, column);
                }
                for (i, row) in rows.into_iter().enumerate() {
                    let (px, py) = (h.scale.x(54), h.scale.y(54 + 24 * i as i32));
                    h.band.text(h.kit.hint, px, py, TEAL, row);
                }
            },
        );
    }
}

/// One seed's row as it should read: its fingerprint, its kind, whether it
/// has a passphrase and whether it is in use.
type SeedRow = (&'static str, &'static str, bool, bool);

/// **Each seed is on its own row, by its fingerprint and kind, `PP` if it
/// has a passphrase, lit if in use**, on both pages; DELETE SEED? names the
/// one it deletes.
#[test]
fn every_seed_row_draws_its_own_seed() {
    use kassigner_fw::ui::seeds::Kind;
    let seed = |fingerprint, kind, passphrase, active| Seed {
        fingerprint,
        kind,
        passphrase,
        active,
        backed: true,
    };
    let seeds = [
        seed([0x73, 0xc5, 0xda, 0x0a], Kind::Words12, true, false),
        seed([0x0a, 0x1b, 0x2c, 0x3d], Kind::Words24, false, false),
        seed([0x5e, 0x6f, 0x7a, 0x8b], Kind::Xprv, false, false),
        seed([0x9c, 0x0d, 0x1e, 0x2f], Kind::Key, false, false),
        seed([0x44, 0x55, 0x66, 0x77], Kind::Words24, true, true),
    ];
    let pages: [&[SeedRow]; 2] = [
        &[
            ("73c5da0a", "12w", true, false),
            ("0a1b2c3d", "24w", false, false),
            ("5e6f7a8b", "xprv", false, false),
        ],
        &[
            ("9c0d1e2f", "KEY", false, false),
            ("44556677", "24w", true, true),
        ],
    ];
    for (page, rows) in pages.into_iter().enumerate() {
        for (slot, &(fingerprint, kind, passphrase, active)) in rows.iter().enumerate() {
            let top = 88 + 46 * slot as i32;
            says(
                fingerprint,
                // The row, short of its delete button.
                &[(40, top, 188, 42)],
                |b, s, k| seeds::draw(b, s, k, &seeds, 6, page, None),
                |h| {
                    let (face, edge, ink) = if active {
                        (CARD_EDGE, TEAL, TEAL)
                    } else {
                        (FACE, CARD_EDGE, TEXT)
                    };
                    h.tile((44, top, 232, 42), 6, (face, edge), 1);
                    let (x, y, _, high) = bounds(h.scale.zone(44, top, 232, 42));
                    let (s, k) = (h.scale, h.kit);
                    let icon = y + (high - i32::from(k.icons.side)) / 2;
                    h.band
                        .icon(x + s.len(6), icon, k.icons, Icon::Fingerprint, ink);
                    let base = y + s.len(28);
                    h.band.text(k.title, x + s.len(36), base, ink, fingerprint);
                    h.band.text(k.body, x + s.len(130), base, ink, kind);
                    if passphrase {
                        h.band
                            .text(k.hint, x + s.len(170), y + s.len(26), ORANGE, "PP");
                    }
                },
            );
        }
    }

    for (seed, line) in seeds.iter().zip([
        "Slot: 73c5da0a (12-word seed)",
        "Slot: 0a1b2c3d (24-word seed)",
        "Slot: 5e6f7a8b (xprv)",
        "Slot: 9c0d1e2f (KEY)",
        "Slot: 44556677 (24-word seed)",
    ]) {
        let mut out = [0u8; 40];
        let named = seed.describe(&mut out);
        dialog_says(
            &dialog::delete(named, None),
            ("DELETE SEED?", ORANGE, RED_BUTTON),
            [
                (line, TEXT),
                ("This action is irreversible.", ORANGE),
                ("Without a backup, your funds", TEXT),
                ("will be permanently lost.", TEXT),
            ],
            ("CANCEL", "DELETE", RED_BUTTON, TEXT),
        );
    }
}

// ── A savings card and a group ──────────────────────────────────────────────

/// **A savings card draws its day and its whole address, the owner's key,
/// then the recovery wallet's, and says of each whether it is this
/// seed's.**
#[test]
fn a_savings_card_draws_its_addresses_and_whose_they_are() {
    let shown = savings::Shown {
        address: CARD,
        // 14 March 2030, 09:30 UTC.
        unlock: 1_899_711_000_000,
        owner: CARD_OWNER,
        recovery: Some(CARD_RECOVERY),
        owner_seen: Seen::At(4),
        recovery_seen: Seen::NotFound,
        file: false,
    };
    let inside = (30, 52, 260, 126);
    says(
        "SAVINGS CARD",
        &[TITLE, inside],
        |b, s, k| savings::draw(b, s, k, &shown, 0, None),
        |h| {
            h.title(TEXT, TEAL, "SAVINGS CARD");
            h.tile(inside, 10, (FACE, CARD_EDGE), 1);
            let (s, k) = (h.scale, h.kit);
            let (icon, gap, base) = (i32::from(k.icons.side), s.len(6), s.y(84));
            let (day, hour) = ("14/03/2030", "09:30 UTC");
            let wide = icon + gap + k.title.width(day) + gap + k.body.width(hour);
            let x = s.x(160) - wide / 2;
            h.band
                .icon(x, base - icon + s.len(4), k.icons, Icon::Lock, ORANGE);
            let x = x + icon + gap;
            h.band.text(k.title, x, base, ORANGE, day);
            let x = x + k.title.width(day) + gap;
            h.band.text(k.body, x, base, TEXT_DIM, hour);
            h.lit_lines(
                118,
                &[
                    "kaspa:ppx4y2gfned75sa9w",
                    "64fw7rjumtng5yyzs4s4vmr",
                    "v6appfgut0jcv5q4pg9pg",
                ],
            );
        },
    );
    let owner = [
        "kaspa:qqdcf32k0vfxgsyet",
        "5ldt246q4jaw8scx3sysx0l",
        "nstlt6w4m5rc72kqpk9q3",
    ];
    let recovery = [
        "kaspa:qpx5kmx3xcgr9j5m6",
        "2htnkgq4fx5tk02mq9vjs3n",
        "wnz9rfe9f5rkvz0673pmd",
    ];
    for (page, title, pill, look, lines) in [
        (1, "OWNER", "THIS SEED #4", (TEAL, TEAL, BACKGROUND), owner),
        (
            2,
            "RECOVERY",
            "NOT IN THIS SEED",
            (FACE, CARD_EDGE, TEXT_DIM),
            recovery,
        ),
    ] {
        says(
            title,
            &[TITLE, inside],
            |b, s, k| savings::draw(b, s, k, &shown, page, None),
            |h| {
                h.title(TEXT, TEAL, title);
                h.tile(inside, 10, (FACE, CARD_EDGE), 1);
                let (s, k) = (h.scale, h.kit);
                let (w, high, top) = (k.hint.width(pill) + s.len(14), s.len(20), s.y(60));
                let x = s.x(160) - w / 2;
                let z = Zone::new(x as u16, top as u16, w as u16, high as u16);
                let (face, edge, ink) = look;
                card(h.band, z, high / 2, face, edge, 1);
                h.band
                    .text_centered(k.hint, x + w / 2, top + s.len(15), ink, pill);
                h.lit_lines(108, &lines);
            },
        );
    }
}

/// **DESCRIPTOR lists every key of the group in its order, this seed's lit,
/// under the group's M of N**; CREATE MULTISIG has M over N.
#[test]
fn a_group_draws_its_m_of_n_and_all_its_keys() {
    use kassigner_fw::ui::multisig;
    let keys = [
        "kpub2AAAAAAmiddleofthekeyAAAAAA",
        "kpub2BBBBBBmiddleofthekeyBBBBBB",
        "kpub2CCCCCCmiddleofthekeyCCCCCC",
    ];
    says(
        "DESCRIPTOR",
        &[TITLE, (0, 44, 320, 138)],
        |b, s, k| multisig::draw_descriptor(b, s, k, (2, 3), &keys, Some(1), None),
        |h| {
            h.title(TEXT, TEAL, "DESCRIPTOR");
            h.text(h.kit.body, 60, ORANGE, "2-of-3 multisig");
            let lines = [
                ("0: kpub2AAAAA...AAAAAA", TEXT),
                ("1: kpub2BBBBB...BBBBBB", ACCENT),
                ("2: kpub2CCCCC...CCCCCC", TEXT),
            ];
            let widest = lines.map(|(l, _)| h.kit.title.width(l)).into_iter().max();
            let x = h.scale.x(160) - widest.unwrap() / 2;
            for ((line, ink), y) in lines.into_iter().zip([110, 132, 154]) {
                h.band.text(h.kit.title, x, h.scale.y(y), ink, line);
            }
        },
    );
    says(
        "CREATE MULTISIG",
        &[TITLE, UNDER],
        |b, s, k| multisig::draw_create(b, s, k, 2, 3),
        |h| {
            h.title(TEXT, TEAL, "CREATE MULTISIG");
            for (label, y, top, number) in [
                ("Required sigs (M):", 62, 70, "2"),
                ("Total keys (N):", 128, 136, "3"),
            ] {
                h.text(h.kit.body, y, TEXT_DIM, label);
                for (x, sign) in [(70, "-"), (206, "+")] {
                    h.tile((x, top, 44, 34), 6, (FACE, TEAL), 1);
                    h.middle(h.kit.title, (x, top, 44, 34), TEXT, sign);
                }
                h.middle(h.kit.word, (114, top, 92, 34), ACCENT, number);
            }
            h.tile((80, 188, 160, 34), 6, (TEAL, TEAL), 1);
            h.middle(h.kit.title, (80, 188, 160, 34), BACKGROUND, "NEXT");
        },
    );
}

// ── Questions ───────────────────────────────────────────────────────────────

/// Compare all of a dialog with its title, its four lines and its two
/// answers: the left one outlined, the right one's face and ink given.
fn dialog_says(
    d: &dialog::Dialog<'_>,
    (title, ink, rule): (&str, u16, u16),
    lines: [(&str, u16); 4],
    (left, right, face, label): (&str, &str, u16, u16),
) {
    says(
        title,
        &[TITLE, UNDER],
        |b, s, k| dialog::draw(b, s, k, d, None),
        |h| {
            h.title(ink, rule, title);
            for ((line, ink), y) in lines.into_iter().zip([65, 95, 120, 145]) {
                h.text(h.kit.body, y, ink, line);
            }
            h.answers((left, BACKGROUND, TEAL, TEAL), (right, face, face, label));
        },
    );
}

/// **A signature that is wrong, or cannot be checked, is never titled
/// valid.**
#[test]
fn a_checked_signature_is_titled_as_it_came_out() {
    for (valid, title, ink) in [
        (Some(true), "VALID SIGNATURE", TEAL),
        (Some(false), "INVALID SIGNATURE", DANGER),
        (None, "CANNOT CHECK", ORANGE),
    ] {
        dialog_says(
            &dialog::checked(valid),
            (title, ink, ink),
            [("Signed by:", TEXT_DIM), ("", TEXT), ("", TEXT), ("", TEXT)],
            ("BACK", "DETAILS", GREEN_BUTTON, TEXT),
        );
    }
}

/// **The warning before a save with no password says a passphrase protects
/// the funds only when there is one.** Held, its answer and every other held
/// one says for how long, the time [`HOLD_US`] asks, and fills as it goes.
///
/// [`HOLD_US`]: kassigner_fw::flow::HOLD_US
#[test]
fn a_save_with_no_password_says_what_protects_it() {
    let title = ("WARNING", ORANGE, RED_BUTTON);
    let answers = ("CANCEL", "SAVE", RED_BUTTON, TEXT);
    dialog_says(
        &dialog::no_password(None, true),
        title,
        [
            ("NO PASSWORD ON THIS FILE", ORANGE),
            ("Only your passphrase", TEXT_DIM),
            ("protects your funds.", TEXT_DIM),
            ("The words alone are exposed.", TEXT_DIM),
        ],
        answers,
    );
    dialog_says(
        &dialog::no_password(None, false),
        title,
        [
            ("NO PASSWORD ON THIS FILE", ORANGE),
            ("Nothing protects this backup.", TEXT_DIM),
            ("Anyone with this card", TEXT_DIM),
            ("has your words.", TEXT_DIM),
        ],
        answers,
    );

    let hold = format!("HOLD {}s", kassigner_fw::flow::HOLD_US / 1_000_000);
    for held in [
        dialog::no_password(Some(50), true),
        dialog::no_password(Some(50), false),
        dialog::format(Some(50)),
        dialog::delete("Slot: 73c5da0a (xprv)", Some(50)),
        dialog::delete_backup("SD0001.KAS", Some(50)),
    ] {
        says(
            held.title,
            &[(165, 182, 130, 48)],
            |b, s, k| dialog::draw(b, s, k, &held, None),
            |h| {
                let at = (170, 185, 120, 40);
                h.tile(at, 8, (RED_BUTTON, RED_BUTTON), h.scale.len(2));
                let (x, y, w, high) = bounds(h.scale.zone(at.0, at.1, at.2, at.3));
                let inset = h.scale.len(5);
                let half = (w - 2 * inset) / 2;
                h.band
                    .fill(x + inset, y + inset, half, high - 2 * inset, RED);
                let base = y + h.scale.len(27);
                h.band
                    .text_centered(h.kit.title, x + w / 2, base, TEXT, &hold);
            },
        );
    }
}

/// **HIDE BACKUP? says the photo, the carrier, the descriptor, and whether a
/// hint goes too.**
#[test]
fn hide_backup_draws_its_carrier_and_its_hint() {
    use kassigner_protocol::stego::Carrier;
    for (carrier, name) in [
        (Carrier::Descriptor, "Descriptor"),
        (Carrier::Picture, "Picture"),
        (Carrier::Both, "Both"),
    ] {
        for (hint, said) in [(true, "With recovery hint"), (false, "No recovery hint")] {
            says(
                name,
                &[TITLE, UNDER],
                |b, s, k| {
                    let d = kassigner_fw::ui::stego::confirm(
                        k,
                        s,
                        "ROCKY.JPG",
                        carrier,
                        "Rocky 2024",
                        hint,
                    );
                    dialog::draw(b, s, k, &d, None);
                },
                |h| {
                    h.title(TEXT, TEAL, "HIDE BACKUP?");
                    h.text(h.kit.body, 65, TEXT, "ROCKY.JPG");
                    h.text(h.kit.body, 95, TEAL, name);
                    h.text(h.kit.body, 120, TEXT_DIM, "Rocky 2024");
                    h.text(h.kit.body, 145, TEXT_DIM, said);
                    h.answers(
                        ("CANCEL", BACKGROUND, TEAL, TEAL),
                        ("CONFIRM", TEAL, TEAL, BACKGROUND),
                    );
                },
            );
        }
    }
}

// ── What boot found ─────────────────────────────────────────────────────────

/// **Only a provisioned unit with nothing open, one key and its image read
/// ends on Verified OK**, and the hash shown is the image's two ends.
#[test]
fn the_verification_screen_draws_its_hash_and_its_verdict() {
    const HASH: (&str, u16) = ("Hash: a654a85f...b941b4cb", TEXT_DIM);
    const UNREAD: (&str, u16) = ("Hash: not read", DANGER);
    const OPEN: (&str, u16) = ("Open: download", DANGER);
    const ALL: (&str, u16) = ("Open: key slot, JTAG, download", DANGER);
    const OFF: (&str, u16) = ("eFuse: Secure Boot off", ORANGE);
    const SET: (&str, u16) = ("eFuse: provisioned", TEXT_DIM);
    const TWO: (&str, u16) = ("eFuse: 2 keys trusted", TEXT_DIM);
    const THREE: (&str, u16) = ("eFuse: 3 keys trusted", TEXT_DIM);
    const TAP: &str = "tap to continue";
    for (verdict, read, fuses, status, foot) in [
        (Verdict::Provisioned, true, SET, ("Verified OK", TEAL), ""),
        (
            Verdict::Provisioned,
            false,
            SET,
            ("Check failed", DANGER),
            TAP,
        ),
        (Verdict::Keys(2), true, TWO, ("Check your keys", ORANGE), ""),
        (
            Verdict::Keys(3),
            true,
            THREE,
            ("Check your keys", ORANGE),
            "",
        ),
        (Verdict::Keys(2), false, TWO, ("Check failed", DANGER), TAP),
        (Verdict::Blank, true, OFF, ("Not provisioned", ORANGE), ""),
        (Verdict::Blank, false, OFF, ("Not provisioned", ORANGE), TAP),
        (
            Verdict::Holes(DOWNLOAD_OPEN),
            true,
            OPEN,
            ("NOT SECURE", DANGER),
            TAP,
        ),
        (
            Verdict::Holes(ALL_OPEN),
            false,
            ALL,
            ("NOT SECURE", DANGER),
            TAP,
        ),
        (
            Verdict::Misread,
            true,
            ("eFuse: read with errors", DANGER),
            ("NOT SECURE", DANGER),
            TAP,
        ),
        (
            Verdict::Misread,
            false,
            ("eFuse: read with errors", DANGER),
            ("NOT SECURE", DANGER),
            TAP,
        ),
    ] {
        let hash = if read { HASH } else { UNREAD };
        says(
            status.0,
            // Under the coin.
            &[(0, 110, 320, 130)],
            |b, s, k| verified(s, k, read, verdict, None)(b),
            |h| {
                h.text(h.kit.title, 135, TEXT, "Version: 1.1.0");
                h.text(h.kit.body, 165, hash.1, hash.0);
                h.text(h.kit.body, 190, fuses.1, fuses.0);
                h.text(h.kit.title, 215, status.1, status.0);
                h.text(h.kit.hint, 234, TEXT_DIM, foot);
            },
        );
    }
    // About says the same, over the unit's name.
    says(
        "about, two keys",
        &[(0, 110, 320, 130)],
        |b, s, k| verified(s, k, true, Verdict::Keys(2), Some("M5Stack CoreS3"))(b),
        |h| {
            h.text(h.kit.title, 135, TEXT, "Version: 1.1.0");
            h.text(h.kit.body, 165, HASH.1, HASH.0);
            h.text(h.kit.body, 190, TWO.1, TWO.0);
            h.text(h.kit.title, 215, ORANGE, "Check your keys");
            h.text(h.kit.hint, 234, TEXT_DIM, "M5Stack CoreS3");
        },
    );
}

// ── Typing ──────────────────────────────────────────────────────────────────

/// A line of text being typed, the cursor at `cursor`.
fn typed(text: &str, cursor: usize) -> keyboard::Line<'_> {
    keyboard::Line {
        text,
        cursor,
        note: None,
        mode: keyboard::Mode::Text { full: false },
        word: None,
    }
}

/// **Every key has on it the character it types**, on every page of the
/// keyboard and on a raw key's.
#[test]
fn a_key_draws_the_character_it_types() {
    let pages: [[&str; 3]; 5] = [
        ["abcdefghi", "jklmnopqr", "stuvwxyz"],
        ["ABCDEFGHI", "JKLMNOPQR", "STUVWXYZ"],
        ["123456789", "0!@#$%^&*", "()-_=+.,"],
        ["?/\\|~`<>;", "\"'{}[]:-!", "@#$%^&*+"],
        ["123456789", "0ABCDEF", ""],
    ];
    for (page, rows) in pages.into_iter().enumerate() {
        let page = page as u8;
        let mode = if page == 4 {
            keyboard::Mode::Hex { full: false }
        } else {
            keyboard::Mode::Text { full: false }
        };
        // Keys 33 wide, 35 apart, each row centred; the third row's after
        // the page key.
        let keys: Vec<(At, char)> = rows
            .iter()
            .zip([(80, 0), (118, 0), (156, 1)])
            .flat_map(|(row, (y, lead))| {
                let n = row.len() as i32 + lead;
                let left = (320 - (n * 35 - 2)) / 2;
                row.chars()
                    .enumerate()
                    .map(move |(i, c)| ((left + 35 * (lead + i as i32), y, 33, 34), c))
            })
            .collect();
        let areas = [(0, 80, 320, 74), (37, 154, 283, 38)];
        says(
            "a page of the keyboard",
            if page == 4 { &areas[..1] } else { &areas },
            |b, s, k| {
                let line = keyboard::Line {
                    mode,
                    ..typed("", 0)
                };
                keyboard::draw(b, s, k, "TITLE", page, line);
            },
            |h| {
                for &(at, c) in &keys {
                    h.tile(at, 4, (FACE, CARD_EDGE), 1);
                    h.middle(h.kit.key, at, TEXT, &c.to_string());
                }
            },
        );
        for size in SIZES {
            let scale = Scale::for_panel(size);
            for &((x, y, w, high), c) in &keys {
                let (x, y) = (scale.x(x + w / 2) as u16, scale.y(y + high / 2) as u16);
                assert_eq!(
                    keyboard::target(scale, page, mode, x, y),
                    Some(keyboard::Target::Key(keyboard::Key::Char(c as u8))),
                    "page {page} at {size:?}"
                );
            }
        }
    }
}

/// **The text on both sides of the cursor is drawn**, as much as fits, and a
/// mark says when some is hidden before it.
#[test]
fn the_line_draws_the_text_past_the_cursor_and_marks_what_it_hides() {
    const LONG: &str = "The quick brown fox jumps over the lazy dog, 0123456789 times!";
    // The text, where the cursor is, and what the line shows of it before
    // and after the cursor, on the small panel and the large.
    let both = |shown: (&'static str, &'static str)| [shown, shown];
    for (text, cursor, shown, hidden) in [
        ("Rocky 2024", 5, both(("Rocky", " 2024")), false),
        ("Rocky 2024", 0, both(("", "Rocky 2024")), false),
        (
            LONG,
            4,
            [
                ("The ", "quick brown fox jumps ov"),
                ("The ", "quick brown fox jumps ove"),
            ],
            false,
        ),
        (
            LONG,
            62,
            [
                (" lazy dog, 0123456789 times!", ""),
                ("e lazy dog, 0123456789 times!", ""),
            ],
            true,
        ),
    ] {
        says(
            text,
            &[(0, 44, 320, 28)],
            |b, s, k| keyboard::draw(b, s, k, "TITLE", 0, typed(text, cursor)),
            |h| {
                let (s, k) = (h.scale, h.kit);
                let (before, after) = shown[usize::from(s.panel_width() > 320)];
                let (x, base) = (s.x(10), s.y(64));
                let mid = x + h.band.text(k.key, x, base, TEXT, before);
                h.band.text(k.key, mid, base, TEXT, after);
                if hidden {
                    h.band.text(k.hint, s.x(2), s.y(56), TEAL, "<");
                }
                let up = i32::from(k.key.ascent);
                h.band.fill(mid, base - up, s.len(2), up + s.len(2), TEAL);
            },
        );
    }
}

/// **The keypad draws each digit on the key that types it, and the number
/// typed**, or `_` with none.
#[test]
fn the_keypad_draws_its_digits_and_the_number() {
    use kassigner_fw::ui::keypad::{self, Key, Target};
    let keys = ["1", "2", "3", "4", "5", "6", "7", "8", "9", "C", "0", "GO"];
    let at = |i: usize| (55 + 75 * (i as i32 % 3), 76 + 34 * (i as i32 / 3), 65, 30);
    for (number, shown) in [("", "_"), ("407", "407"), ("99999", "99999")] {
        says(
            "the keypad",
            &[TITLE, UNDER],
            |b, s, k| {
                keypad::draw(b, s, k, "GO TO ADDRESS #", number, "Type index, tap GO");
            },
            |h| {
                h.title(TEXT, TEAL, "GO TO ADDRESS #");
                h.tile((80, 42, 160, 28), 4, (FACE, TEAL), 1);
                h.text(h.kit.title, 62, TEXT, shown);
                for (i, label) in keys.into_iter().enumerate() {
                    let (thick, ink) = if label == "GO" {
                        (h.scale.len(2), TEAL)
                    } else {
                        (1, TEXT)
                    };
                    h.tile(at(i), 4, (FACE, TEAL), thick);
                    h.middle(h.kit.title, at(i), ink, label);
                }
                h.text(h.kit.hint, 228, TEXT_DIM, "Type index, tap GO");
            },
        );
    }
    for size in SIZES {
        let scale = Scale::for_panel(size);
        for (i, label) in keys.into_iter().enumerate() {
            let (x, y, w, high) = at(i);
            let (x, y) = (scale.x(x + w / 2) as u16, scale.y(y + high / 2) as u16);
            let want = match label {
                "C" => Key::Clear,
                "GO" => Key::Go,
                digit => Key::Digit(digit.parse().unwrap()),
            };
            assert_eq!(
                keypad::target(scale, x, y),
                Some(Target::Key(want)),
                "at {size:?}"
            );
        }
    }
}

/// **BIP85 CHILD draws the index a child is derived at**, and its length.
#[test]
fn bip85_child_draws_its_index() {
    for (words, index, length, number) in [
        (12, 0, "12-word child", "0"),
        (24, 407, "24-word child", "407"),
    ] {
        says(
            "BIP85 CHILD",
            &[TITLE, (0, 44, 320, 52), (117, 96, 86, 38)],
            |b, s, k| kassigner_fw::ui::bip85::draw(b, s, k, words, index),
            |h| {
                h.title(TEXT, TEAL, "BIP85 CHILD");
                h.text(h.kit.body, 58, TEXT_DIM, length);
                h.text(h.kit.body, 85, ORANGE, "Child Index");
                h.tile((120, 98, 80, 34), 4, (FACE, TEAL), 1);
                h.middle(h.kit.header, (120, 98, 80, 34), TEXT, number);
            },
        );
    }
}

/// **Each die is drawn on the button that takes it**, by its pips, and the
/// title counts the rolls.
#[test]
fn the_dice_are_drawn_where_they_are_touched() {
    use kassigner_fw::ui::dice::{self, Target};
    says(
        "the count of rolls",
        &[(36, 0, 248, 33)],
        |b, s, k| dice::draw(b, s, k, 37, 99),
        |h| h.text(h.kit.header, 25, TEXT, "DICE 37/99"),
    );
    // Each face's pips, three rows of three.
    let faces = [
        "....#....",
        "#.......#",
        "#...#...#",
        "#.#...#.#",
        "#.#.#.#.#",
        "#.##.##.#",
    ];
    for size in SIZES {
        let (scale, kit) = (Scale::for_panel(size), kit(size));
        let mut panel = Panel::new(size.width, size.height);
        let mut buf = vec![0u16; size.pixels()];
        let area = whole(&panel);
        render(&mut panel, area, BACKGROUND, &mut buf, |b| {
            dice::draw(b, scale, kit, 37, 99);
        })
        .unwrap();
        for (i, pips) in faces.into_iter().enumerate() {
            let (col, row) = (i as i32 % 3, i as i32 / 3);
            let (x, y, w, high) = bounds(scale.zone(12 + 100 * col, 72 + 65 * row, 91, 54));
            let (cx, cy) = (x + w / 2, y + high / 2);
            assert_eq!(
                dice::target(scale, 37, cx as u16, cy as u16),
                Some(Target::Face(i as u8 + 1))
            );
            let step = (high - scale.len(10)) / 4;
            for (k, pip) in pips.chars().enumerate() {
                let (dx, dy) = (k as i32 % 3 - 1, k as i32 / 3 - 1);
                let at = panel.at((cx + dx * step) as u16, (cy + dy * step) as u16);
                let want = if pip == '#' { BACKGROUND } else { TEAL };
                assert_eq!(at, want, "face {}, pip {k}, at {size:?}", i + 1);
            }
        }
    }
}

// ── Reasons and counts ──────────────────────────────────────────────────────

/// **ERROR, PANIC and a failed card job say why.**
#[test]
fn a_failure_draws_its_reason() {
    says(
        "ERROR",
        &[TITLE, UNDER],
        |b, s, k| {
            refusal::draw(
                b,
                s,
                k,
                (refusal::NOT_REVIEWABLE, refusal::NON_STANDARD_OUTPUT),
            );
        },
        |h| {
            h.title(DANGER, DANGER, "ERROR");
            h.text(h.kit.title, 100, TEXT, "Cannot review");
            h.text(h.kit.body, 130, TEXT_DIM, "Non-standard output");
        },
    );
    says(
        "ERROR in one line",
        &[TITLE, UNDER],
        |b, s, k| refusal::draw(b, s, k, refusal::NOT_A_SEED),
        |h| {
            h.title(DANGER, DANGER, "ERROR");
            h.text(h.kit.title, 120, TEXT_DIM, "Invalid seed phrase");
        },
    );
    says(
        "PANIC",
        &[(0, 0, 320, 240)],
        |b, s, k| refusal::panic(b, s, k, refusal::SELF_TEST),
        |h| {
            h.band.fill(0, 0, 480, 320, DANGER);
            h.text(h.kit.header, 60, TEXT, "!!! PANIC !!!");
            h.text(h.kit.body, 120, TEXT, "Self-test failed");
            h.text(h.kit.header, 180, TEXT, "NO BOOT");
        },
    );
    let absent = card::Error::Device(kassigner_fat32::block::Error::NotPresent);
    for (outcome, why) in [
        (Outcome::Failed(card::Error::Data), "Data mismatch"),
        (
            Outcome::Failed(card::Error::Backup("Wrong password or damaged file")),
            "Wrong password or damaged file",
        ),
        (Outcome::Failed(absent), "No SD card"),
    ] {
        says(
            why,
            &[TITLE_AND_UNDER],
            |b, s, k| sd_card::done(b, s, k, (Job::Write, outcome), SAID),
            |h| {
                h.text(h.kit.title, 120, DANGER, "Backup Failed");
                h.text(h.kit.body, 150, TEXT_DIM, why);
            },
        );
        says(
            why,
            &[TITLE_AND_UNDER],
            |b, s, k| sd_card::done(b, s, k, (Job::Test, outcome), SAID),
            |h| {
                h.title(DANGER, DANGER, "Test FAILED");
                h.text(h.kit.body, 60, TEXT, "SD card test failed:");
                h.text(h.kit.body, 80, TEXT, why);
            },
        );
    }
}

/// The whole design, for a screen with no buttons.
const TITLE_AND_UNDER: At = (0, 0, 320, 240);

/// **A multisig reply counts the signatures it has out of those it needs**,
/// orange until it has them all.
#[test]
fn a_reply_counts_its_signatures() {
    use kassigner_fw::ui::kpub;
    for (signed, count, ink) in [
        ((1, 3), "1/3", ORANGE),
        ((2, 3), "2/3", ORANGE),
        ((3, 3), "3/3", TEAL),
    ] {
        says(
            count,
            &[(240, 20, 80, 60)],
            |b, s, k| {
                let panel = if s.panel_width() == 320 {
                    (320, 240)
                } else {
                    (480, 320)
                };
                kpub::signer(b, s, k, panel, signed);
            },
            |h| {
                // Beside the code's square: half way from it to the edge.
                let x = if h.scale.panel_width() == 320 {
                    280
                } else {
                    400
                };
                let (y, below) = (h.scale.y(40), h.scale.y(70));
                h.band.text_centered(h.kit.hint, x, y, TEXT_DIM, "SIGNER");
                h.band.text_centered(h.kit.title, x, below, ink, count);
            },
        );
    }
}

/// **A photo's long name is drawn whole in the body font before it is cut**,
/// and cut in the middle only when it is too wide for that too. Two names
/// alike at both ends can still read the same: these two pairs do, on both
/// panels.
#[test]
fn a_long_photo_name_is_drawn_smaller_before_it_is_cut() {
    // Each name, and what its row says in the title font or in the body's,
    // on the small panel and the large.
    let whole = |name: &'static str, title: bool| (name, title, [name, name]);
    let cut = |name, small, large| (name, false, [small, large]);
    for (name, title, shown) in [
        whole("ROCKY.JPG", true),
        whole("Rocky at the lake 2024.jpg", false),
        cut(
            "IMG_20241014_153022_HDR.jpg",
            "IMG_202410...22_HDR.jpg",
            "IMG_20241...22_HDR.jpg",
        ),
        cut(
            "IMG_20241014_163022_HDR.jpg",
            "IMG_202410...22_HDR.jpg",
            "IMG_20241...22_HDR.jpg",
        ),
        cut(
            "Summer in Asturias 1 (edited).jpg",
            "Summer in As... (edited).jpg",
            "Summer in As... (edited).jpg",
        ),
        cut(
            "Summer in Asturias 2 (edited).jpg",
            "Summer in As... (edited).jpg",
            "Summer in As... (edited).jpg",
        ),
    ] {
        let long = long_slots(&[name]);
        says(
            name,
            &[(44, 46, 232, 42)],
            |b, s, k| {
                let names = [*b"PHOTO   JPG"];
                backup::list_with(
                    b,
                    s,
                    k,
                    "SELECT PHOTO",
                    (0, &names, &long),
                    0,
                    (Icon::Page, false),
                );
            },
            |h| {
                h.tile((44, 46, 232, 42), 6, (FACE, TEAL), 1);
                let (s, k) = (h.scale, h.kit);
                let (x, y, _, high) = bounds(s.zone(44, 46, 232, 42));
                let icon = y + (high - i32::from(k.icons.side)) / 2;
                h.band.icon(x + s.len(8), icon, k.icons, Icon::Page, TEAL);
                let font = if title { k.title } else { k.body };
                let said = shown[usize::from(s.panel_width() > 320)];
                h.band.text(font, x + s.len(42), y + s.len(28), TEXT, said);
            },
        );
    }
}
