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

//! The review pages, a message's pages and the savings card: their targets,
//! amounts, addresses and lock times, and what each page draws.

use super::*;

/// The review's targets count where drawn and apart on both panels: page
/// arrows in the side columns as a list's, CONFIRM SEND?'s answers as a
/// dialog's, nothing between the columns.
#[test]
fn the_review_targets_are_apart() {
    for size in SIZES {
        let scale = Scale::for_panel(size);
        for confirm in [false, true] {
            let zones: Vec<_> = [
                review::Target::Nav(Nav::Back),
                review::Target::Nav(Nav::Home),
                review::Target::Previous,
                review::Target::Next,
                review::Target::Cancel,
                review::Target::Confirm,
            ]
            .into_iter()
            .filter_map(|t| review::zone(scale, confirm, t).map(|z| (t, z)))
            .collect();
            assert_eq!(zones.len(), if confirm { 5 } else { 4 }, "{size:?}");
            check(
                size,
                &zones,
                |x, y| review::target(scale, confirm, x, y),
                |_, _| false,
            );
        }
        // The arrows' columns are a list's page strips, across.
        let list = chrome::List { top: 60, rows: 3 };
        for (t, nav) in [
            (review::Target::Previous, Nav::PageUp),
            (review::Target::Next, Nav::PageDown),
        ] {
            let (ours, theirs) = (review::zone(scale, false, t).unwrap(), list.nav(scale, nav));
            assert_eq!(
                (ours.x, ours.width),
                (theirs.x, theirs.width),
                "{t:?} at {size:?}"
            );
        }
        // Between the columns nothing counts: the address is not a page.
        for x in [
            scale.x(SIDE_COLUMN),
            scale.x(160),
            scale.x(RIGHT_COLUMN) - 1,
        ] {
            for y in [scale.y(70), scale.y(120), scale.y(170)] {
                for confirm in [false, true] {
                    assert_eq!(
                        review::target(scale, confirm, x as u16, y as u16),
                        None,
                        "({x}, {y}) at {size:?}, confirm {confirm}"
                    );
                }
            }
        }
        // Nothing that turns a page is where CONFIRM is: a second tap where
        // the last page was turned does not sign.
        let confirm = review::zone(scale, true, review::Target::Confirm).unwrap();
        for t in [review::Target::Previous, review::Target::Next] {
            let z = review::zone(scale, false, t).unwrap();
            assert!(!overlap(&z, &confirm), "{t:?} over CONFIRM at {size:?}");
        }
        // CONFIRM SEND?'s answers are a dialog's, where every other
        // question puts them.
        for (ours, theirs) in [
            (review::Target::Cancel, dialog::Target::Cancel),
            (review::Target::Confirm, dialog::Target::Accept),
        ] {
            assert_eq!(
                review::zone(scale, true, ours),
                dialog::zone(scale, theirs),
                "{size:?}"
            );
        }
    }
}

/// SAVINGS CARD's targets count where drawn and apart on every page and
/// both panels, its arrows where the review's are and its answers where a
/// dialog's are, and what it draws fits the card.
#[test]
fn the_savings_card_targets_are_apart_and_fit() {
    use savings::Target;
    for size in SIZES {
        let (scale, kit) = (Scale::for_panel(size), kit(size));
        for file in [false, true] {
            for page in 0..3 {
                let zones: Vec<_> = [
                    Target::Nav(Nav::Back),
                    Target::Nav(Nav::Home),
                    Target::Previous,
                    Target::Next,
                    Target::Address,
                    Target::Save,
                    Target::Show,
                    Target::Search,
                ]
                .into_iter()
                .filter_map(|t| savings::zone(scale, (page, file), t).map(|z| (t, z)))
                .collect();
                let address = usize::from(page == 0);
                let search = usize::from(page > 0);
                let answers = if file { 1 } else { 2 };
                assert_eq!(
                    zones.len(),
                    4 + address + search + answers,
                    "{size:?} {page} {file}"
                );
                check(
                    size,
                    &zones,
                    |x, y| savings::target(scale, (page, file), x, y),
                    |_, _| false,
                );
                for (ours, theirs) in [
                    (Target::Previous, review::Target::Previous),
                    (Target::Next, review::Target::Next),
                ] {
                    assert_eq!(
                        savings::zone(scale, (page, file), ours),
                        review::zone(scale, false, theirs),
                        "{size:?}"
                    );
                }
                let save = savings::zone(scale, (page, file), Target::Save);
                let show = savings::zone(scale, (page, file), Target::Show);
                if !file {
                    assert_eq!(save, dialog::zone(scale, dialog::Target::Cancel));
                    assert_eq!(show, dialog::zone(scale, dialog::Target::Accept));
                }
            }
        }
        let room = scale.len(260 - 2 * 8);
        for address in [CARD, CARD_OWNER, CARD_RECOVERY] {
            let per = kassigner_fw::ui::address::address_per_line(scale, kit, address);
            for line in address.as_bytes().chunks(per) {
                let line = core::str::from_utf8(line).unwrap();
                assert!(kit.title.width(line) <= room, "{line:?} at {size:?}");
            }
        }
        let clock = (0..24 * 60)
            .map(|m| kit.body.width(&format!("{:02}:{:02} UTC", m / 60, m % 60)))
            .max()
            .unwrap();
        for date in ["31/12/2026", "16/02/10136"] {
            let day = kit.icons.side as i32 + scale.len(12) + kit.title.width(date) + clock;
            assert!(day <= room, "{date} at {size:?}");
        }
        for pill in ["THIS SEED #999", "NOT IN THIS SEED"] {
            assert!(
                kit.hint.width(pill) + scale.len(14) <= room,
                "{pill} at {size:?}"
            );
        }
        // The search's button: its words inside it on both panels, and it
        // inside its touch, which stays between the arrows' columns.
        let button = savings::search_area(scale);
        let touch = savings::zone(scale, (1, false), savings::Target::Search).unwrap();
        for words in ["SEARCH PAST #998", "SEARCHING #999..."] {
            assert!(
                kit.body.width(words) + scale.len(12) <= i32::from(button.width),
                "{words} at {size:?}"
            );
        }
        assert!(
            touch.x <= button.x
                && touch.y <= button.y
                && button.x + button.width <= touch.x + touch.width
                && button.y + button.height <= touch.y + touch.height,
            "{size:?}"
        );
    }
}

/// Amounts are written in KAS, eight decimals, grouped in thousands.
#[test]
fn review_amounts_are_kas_with_eight_decimals() {
    let mut buf = [0u8; review::AMOUNT_MAX];
    for (sompi, text) in [
        (0, "0.00000000"),
        (1, "0.00000001"),
        (100_000_000, "1.00000000"),
        (499_000_000, "4.99000000"),
        (99_999_999_999, "999.99999999"),
        (100_000_000_000, "1,000.00000000"),
        (123_456_789_012_345_678, "1,234,567,890.12345678"),
        (u64::MAX, "184,467,440,737.09551615"),
    ] {
        assert_eq!(review::kas(sompi, &mut buf), text);
    }
}

/// An address's ends are teal: the five characters after the colon and the
/// last five, nothing else.
#[test]
fn review_addresses_light_their_ends() {
    let a = REVIEW_ADDRESS;
    let lit: Vec<usize> = (0..a.len()).filter(|&i| review::lit(a, i)).collect();
    let n = a.len();
    assert_eq!(lit, [6, 7, 8, 9, 10, n - 5, n - 4, n - 3, n - 2, n - 1]);
    assert_eq!(&a[6..11], "qz20g");
    assert_eq!(&a[n - 5..], "8hfkl");
}

/// A lock time is said as consensus reads it: below rusty-kaspa's threshold
/// a DAA score, grouped in thousands; at or above it a time in
/// milliseconds, day first in UTC, its milliseconds only when it has some.
#[test]
fn review_lock_times_are_said_day_first() {
    use kassigner_kaspa::constants::LOCK_TIME_THRESHOLD;
    let mut buf = [0u8; review::LOCK_TIME_MAX];
    for (value, text) in [
        (1, "DAA score 1"),
        (999, "DAA score 999"),
        (1_000, "DAA score 1,000"),
        (412_345_678, "DAA score 412,345,678"),
        (LOCK_TIME_THRESHOLD - 1, "DAA score 499,999,999,999"),
        (LOCK_TIME_THRESHOLD, "05/11/1985 00:53:20 UTC"),
        (1_798_761_599_000, "31/12/2026 23:59:59 UTC"),
        (1_798_761_599_250, "31/12/2026 23:59:59.250 UTC"),
        (1_835_438_400_007, "29/02/2028 12:00:00.007 UTC"),
        (4_107_542_401_000, "01/03/2100 00:00:01 UTC"),
        (u64::MAX, "03/04/584556019 14:25:51.615 UTC"),
    ] {
        assert_eq!(review::lock_time(value, &mut buf), text);
    }
    assert_eq!(review::lock_time(0, &mut buf), "None");
}

/// LOCK TIME fits between its arrows on both panels for any DAA score and
/// any time to the year 9999; the farthest a `u64` reaches fits the panel.
#[test]
fn the_lock_time_fits() {
    let mut buf = [0u8; review::LOCK_TIME_MAX];
    for size in SIZES {
        let scale = Scale::for_panel(size);
        let kit = kit(size);
        let room = scale.x(298) - scale.x(22);
        for value in [499_999_999_999, 253_402_300_799_999] {
            let w = kit.title.width(review::lock_time(value, &mut buf));
            assert!(w <= room, "{value}: {w} in {room} at {size:?}");
        }
        let w = kit.title.width(review::lock_time(u64::MAX, &mut buf));
        assert!(w <= scale.len(320), "u64::MAX: {w} at {size:?}");
        for line in [
            "Valid only after",
            "Until then no block can take it",
            "Set to",
            "Ignored: every input is final",
        ] {
            let w = kit.body.width(line);
            assert!(w <= room, "{line}: {w} in {room} at {size:?}");
        }
        assert!(kit.header.width("LOCK TIME") <= room);
    }
}

/// The review fits on both panels: the longest titles, the totals from an
/// ordinary amount to past Kaspa's supply (never a number over its label or
/// KAS over an arrow), and an output's amount and address lines.
#[test]
fn the_review_fits() {
    use kassigner_kaspa::address::{encode, Prefix, Version, MAX_ADDRESS_LEN};
    for size in SIZES {
        let scale = Scale::for_panel(size);
        let kit = kit(size);
        let back = kassigner_fw::ui::chrome::corner(scale, Nav::Back);
        let home = kassigner_fw::ui::chrome::corner(scale, Nav::Home);
        let between = i32::from(home.x) - i32::from(back.x + back.width);
        for title in ["TX REVIEW", "CONFIRM SEND?", "OUTPUT 8 (CHANGE)"] {
            let w = kit.header.width(title);
            assert!(w <= between, "{title} is {w} in {between} at {size:?}");
        }

        let label_w = ["Out", "In", "Fee"]
            .iter()
            .map(|l| kit.body.width(l))
            .max()
            .unwrap();
        let mut buf = [0u8; review::AMOUNT_MAX];
        for (sompi, dx, agreed) in [
            (499_000_000, 0, true),
            (499_000_000, 14, true),
            (99_999_999_999, 0, true),
            (2_900_000_000_000_000_000, 0, false),
            (u64::MAX, 0, false),
            (u64::MAX, 14, false),
        ] {
            let t = review::Totals {
                out: sompi,
                spent: sompi,
                fee: sompi,
            };
            let c = review::columns(scale, kit, &t, dx);
            assert_eq!(c.label == scale.x(48 + dx), agreed, "{sompi} at {size:?}");
            // As drawn: its characters spaced.
            let w = c
                .number
                .width_spaced(review::kas(sompi, &mut buf), c.spacing);
            assert!(
                c.label + label_w + scale.len(review::GAP) <= c.right - w,
                "{sompi}: the number over its label at {size:?}"
            );
            assert!(c.right < c.kas, "{sompi} at {size:?}");
            assert!(c.label >= scale.x(22), "{sompi} at {size:?}");
            assert!(
                c.kas + kit.body.width("KAS") <= scale.x(298),
                "{sompi}: KAS over the arrow at {size:?}"
            );
        }

        let room = scale.len(300);
        let amount = review::amount_width(scale, kit.title, review::kas(u64::MAX, &mut buf))
            + kit.body.width(" ")
            + kit.body.width("KAS");
        assert!(amount <= room, "an output's amount at {size:?}");

        // Addresses of many payloads, each version: every line within the
        // panel less its margins.
        let mut widest = 0;
        for seed in 0..512u32 {
            let mut payload = [0u8; 33];
            for (i, b) in payload.iter_mut().enumerate() {
                *b = (seed.wrapping_mul(2_654_435_761).rotate_left(i as u32 % 32) >> 7) as u8
                    ^ (i as u8).wrapping_mul(97);
            }
            for (version, len) in [
                (Version::PubKey, 32),
                (Version::PubKeyEcdsa, 33),
                (Version::ScriptHash, 32),
            ] {
                let mut out = [0u8; MAX_ADDRESS_LEN];
                let n = encode(Prefix::Mainnet, version, &payload[..len], &mut out).unwrap();
                let text = core::str::from_utf8(&out[..n]).unwrap();
                for line in text.as_bytes().chunks(n.div_ceil(3)) {
                    let w = kit.title.width(core::str::from_utf8(line).unwrap());
                    widest = widest.max(w);
                }
            }
        }
        assert!(
            widest <= room,
            "an address line {widest} in {room} at {size:?}"
        );
    }
}

/// What an output's page says of whose it is: its title in its ink, the line
/// over its address, empty for none, and its amount's ink.
struct Whose {
    change: review::Change,
    script: bool,
    title: (&'static str, u16),
    line: &'static str,
    amount: u16,
}

/// Every kind of output a review draws, as output 2, and what its page says:
/// places from the first to the last an index can name.
fn whose() -> [Whose; 6] {
    use kassigner_fw::ui::color::{ORANGE, TEAL, TEXT_DIM};
    use review::Change;
    let said = |change, script, title, line| {
        let (ink, amount) = match change {
            Change::No => (TEXT, ORANGE),
            Change::At(_) | Change::Key | Change::Yours(_) => (TEAL, TEXT_DIM),
        };
        Whose {
            change,
            script,
            title: (title, ink),
            line,
            amount,
        }
    };
    [
        said(Change::No, false, "OUTPUT 2", ""),
        said(Change::No, true, "OUTPUT 2", "To P2SH address"),
        said(Change::At(560), false, "OUTPUT 2 (CHANGE)", "Change #560"),
        said(Change::At(0), true, "OUTPUT 2 (CHANGE)", "P2SH change #0"),
        said(Change::Key, false, "OUTPUT 2 (CHANGE)", ""),
        said(
            Change::Yours(2_147_483_647),
            false,
            "OUTPUT 2 (YOURS)",
            "Receive #2147483647",
        ),
    ]
}

/// What `paint` draws in the panel columns and rows of `area`, on a panel of
/// `size`.
pub(crate) fn drawn(
    size: Size,
    (cols, rows): &(core::ops::Range<i32>, core::ops::Range<i32>),
    paint: &dyn Fn(&mut Band<'_>),
) -> Vec<u16> {
    let mut panel = Panel::new(size.width, size.height);
    let mut buf = vec![0u16; size.pixels()];
    let area = whole(&panel);
    render(&mut panel, area, BACKGROUND, &mut buf, |b| paint(b)).unwrap();
    let mut px = Vec::new();
    for y in rows.clone() {
        for x in cols.clone() {
            px.push(panel.at(x as u16, y as u16));
        }
    }
    px
}

/// Compare each output's page with `expected` drawn on its own, over the
/// design rows' pixels `rows` names, between the side columns. The page is
/// [`review::draw`]'s; `expected` is only the text the page should say there.
fn the_page_says(
    what: &str,
    rows: impl Fn(Scale, &Kit) -> core::ops::Range<i32>,
    expected: impl Fn(&mut Band<'_>, Scale, &Kit, &Whose),
) {
    for size in SIZES {
        let (scale, kit) = (Scale::for_panel(size), kit(size));
        let rows = rows(scale, kit);
        assert!(!rows.is_empty(), "{what} at {size:?}");
        let area = (scale.x(SIDE_COLUMN)..scale.x(RIGHT_COLUMN), rows);
        for w in whose() {
            let shown = review::Shown::Output {
                number: 2,
                value: AMOUNT,
                address: if w.script {
                    REVIEW_P2SH
                } else {
                    REVIEW_ADDRESS
                },
                script: w.script,
                change: w.change,
            };
            let page = drawn(size, &area, &|b| {
                review::draw(b, scale, kit, &shown, (2, 3));
            });
            let want = drawn(size, &area, &|b| expected(b, scale, kit, &w));
            assert!(
                page == want,
                "{what} of {:?}, script {}, at {size:?}",
                w.change,
                w.script
            );
        }
    }
}

/// The amount on the pages [`the_page_says`] draws, in sompi.
const AMOUNT: u64 = 123_450_000_000;

/// Where an output's amount is written, the first and last pixel row its
/// font can reach.
fn amount_rows(scale: Scale, kit: &Kit) -> core::ops::Range<i32> {
    let baseline = scale.y(76);
    baseline - i32::from(kit.title.ascent)..baseline + i32::from(kit.title.descent)
}

/// **An output's title says whose the review found it to be**: CHANGE for the
/// seed's change, the held group's and a raw key's one address, YOURS for the
/// seed's receive address, both teal, and neither for any other. Finding
/// whose it is, is the flow's, and its tests'.
#[test]
fn an_outputs_title_says_whose_it_is() {
    the_page_says(
        "the title",
        // Down to the rule under it.
        |scale, _| 0..scale.y(40),
        |b, scale, kit, w| {
            b.text_centered(kit.header, scale.x(160), scale.y(30), w.title.1, w.title.0);
        },
    );
}

/// **The line over an output's address says the place the review found**: the
/// change or receive index, a script's address as one, and nothing over any
/// other key or a raw key's own.
#[test]
fn the_line_over_an_outputs_address_says_its_place() {
    the_page_says(
        "the line over the address",
        // Down to where an address with no line over it begins.
        |scale, kit| amount_rows(scale, kit).end..scale.y(120) - i32::from(kit.title.ascent),
        |b, scale, kit, w| {
            b.text_centered(kit.body, scale.x(160), scale.y(100), ACCENT, w.line);
        },
    );
}

/// **An output's amount is orange unless the review found it to be the seed's
/// or the held group's**, and dim then.
#[test]
fn an_outputs_amount_is_orange_unless_found_ours() {
    the_page_says("the amount", amount_rows, |b, scale, kit, w| {
        use kassigner_fw::ui::color::TEXT_DIM;
        let mut buf = [0u8; review::AMOUNT_MAX];
        let number = review::kas(AMOUNT, &mut buf);
        let gap = kit.body.width(" ");
        let wide = review::amount_width(scale, kit.title, number) + gap + kit.body.width("KAS");
        let (x, y) = (scale.x(160) - wide / 2, scale.y(76));
        let spacing = scale.len(review::DIGIT_GAP);
        let n = b.text_spaced(kit.title, x, y, w.amount, number, spacing);
        b.text(kit.body, x + n + gap, y, TEXT_DIM, "KAS");
    });
}

/// Compare all `page` draws between its arrows, from under the header to
/// design row `foot`, with `want`: only what the page should say there, each
/// text written out in the test. Something missing, wrong, moved or in
/// another colour fails, and so does anything drawn besides.
fn the_page_is(
    what: &str,
    foot: i32,
    page: impl Fn(&mut Band<'_>, Scale, &Kit),
    want: impl Fn(&mut Band<'_>, Scale, &Kit),
) {
    for size in SIZES {
        let (scale, kit) = (Scale::for_panel(size), kit(size));
        let area = (scale.x(24)..scale.x(296), scale.y(44)..scale.y(foot));
        let page = drawn(size, &area, &|b| page(b, scale, kit));
        let want = drawn(size, &area, &|b| want(b, scale, kit));
        assert!(
            want.iter().any(|&p| p != BACKGROUND),
            "{what}: nothing to compare at {size:?}"
        );
        assert!(page == want, "{what} at {size:?}");
    }
}

/// `text` centred in the body font at design row `y`.
fn note(b: &mut Band<'_>, scale: Scale, kit: &Kit, y: i32, ink: u16, text: &str) {
    b.text_centered(kit.body, scale.x(160), scale.y(y), ink, text);
}

/// An address, or a covenant's id, as the review writes it: these lines from
/// design row `top`, 26 apart, its ends teal ([`review::lit`]).
fn address_says(b: &mut Band<'_>, scale: Scale, kit: &Kit, top: i32, lines: &[&str]) {
    let text = lines.concat();
    let mut at = 0;
    for (row, line) in lines.iter().enumerate() {
        let mut x = scale.x(160) - kit.title.width(line) / 2;
        for c in line.chars() {
            let ink = if review::lit(&text, at) {
                kassigner_fw::ui::color::TEAL
            } else {
                TEXT
            };
            x += b.text(
                kit.title,
                x,
                scale.y(top + row as i32 * 26),
                ink,
                &c.to_string(),
            );
            at += 1;
        }
    }
}

/// The totals' three rows from design row `top`, 28 apart, in
/// [`review::columns`]: each label, its number and the number's ink.
fn totals_say(
    b: &mut Band<'_>,
    scale: Scale,
    kit: &Kit,
    totals: &review::Totals,
    (top, dx): (i32, i32),
    rows: Rows,
) {
    use kassigner_fw::ui::color::TEXT_DIM;
    let c = review::columns(scale, kit, totals, dx);
    for (i, (label, number, ink)) in rows.into_iter().enumerate() {
        let y = scale.y(top + i as i32 * 28);
        b.text(kit.body, c.label, y, TEXT_DIM, label);
        let wide = c.number.width_spaced(number, c.spacing);
        b.text_spaced(c.number, c.right - wide, y, ink, number, c.spacing);
        b.text(kit.body, c.kas, y, TEXT_DIM, "KAS");
    }
}

/// The totals' three rows: each label, its number and the number's ink.
type Rows = [(&'static str, &'static str, u16); 3];

/// What the notes under the totals say: the counts, then the M of N or the
/// warning with its ink, if either is there.
type Notes = (&'static str, Option<(&'static str, u16)>);

/// Totals no two of which are alike, so one in another's row shows, with
/// what their rows say: an ordinary fee, and one over 1 KAS, in red.
fn totals_drawn() -> [(review::Totals, Rows); 2] {
    use kassigner_fw::ui::color::{ORANGE, RED};
    [
        (
            review::Totals {
                out: 499_000_000,
                spent: 500_000_000,
                fee: 1_000_000,
            },
            [
                ("Out", "4.99000000", TEXT),
                ("In", "5.00000000", ORANGE),
                ("Fee", "0.01000000", TEXT),
            ],
        ),
        (
            review::Totals {
                out: 123_456_000_000,
                spent: 123_706_000_000,
                fee: 250_000_000,
            },
            [
                ("Out", "1,234.56000000", TEXT),
                ("In", "1,237.06000000", ORANGE),
                ("Fee", "2.50000000", RED),
            ],
        ),
    ]
}

/// What TX REVIEW and CONFIRM SEND? say under the totals: a single key's
/// spend, a held group's, and one no group was checked against, with the M
/// of N its inputs share and with none, with no group held and with one held
/// that is not matched. No count is another's, so one said in another's place
/// shows.
fn counted() -> [(review::Counted, Notes); 6] {
    use kassigner_fw::ui::color::{ORANGE, WARN};
    let of = |inputs, outputs, group, unchecked, held| review::Counted {
        inputs,
        outputs,
        group,
        unchecked,
        held,
    };
    [
        (of(1, 2, None, false, false), ("1 input, 2 outputs", None)),
        (
            of(4, 5, Some((2, 3)), false, true),
            ("4 inputs, 5 outputs", Some(("2-of-3 multisig", ORANGE))),
        ),
        (
            of(4, 5, Some((2, 3)), true, false),
            (
                "4 inputs, 5 outputs",
                Some(("2 of 3. No Descriptor: change unchecked", WARN)),
            ),
        ),
        (
            of(4, 5, None, true, false),
            (
                "4 inputs, 5 outputs",
                Some(("No Descriptor: change unchecked", WARN)),
            ),
        ),
        (
            of(4, 5, Some((2, 3)), true, true),
            (
                "4 inputs, 5 outputs",
                Some(("Descriptor not matched: change unchecked", WARN)),
            ),
        ),
        (
            of(4, 5, None, true, true),
            (
                "4 inputs, 5 outputs",
                Some(("Descriptor not matched: change unchecked", WARN)),
            ),
        ),
    ]
}

/// **TX REVIEW draws the three totals, each in its own row, the counts, and
/// the M of N or the warning that no group was checked.**
#[test]
fn tx_review_draws_its_totals_and_notes() {
    use kassigner_fw::ui::color::TEXT_DIM;
    for (totals, rows) in totals_drawn() {
        for (counted, (counts, group)) in counted() {
            let shown = review::Shown::Summary {
                totals,
                inputs: counted.inputs,
                outputs: counted.outputs,
                group: counted.group,
                unchecked: counted.unchecked,
                held: counted.held,
            };
            the_page_is(
                &format!("TX REVIEW, {rows:?}, {counted:?}"),
                210,
                |b, scale, kit| review::draw(b, scale, kit, &shown, (0, 3)),
                |b, scale, kit| {
                    totals_say(b, scale, kit, &totals, (76, 0), rows);
                    note(b, scale, kit, 170, TEXT_DIM, counts);
                    if let Some((said, ink)) = group {
                        note(b, scale, kit, 196, ink, said);
                    }
                },
            );
        }
    }
}

/// **CONFIRM SEND? draws the same totals, counts and warning above its
/// answers**: the last thing read before a signature.
#[test]
fn confirm_send_draws_its_totals_and_notes() {
    use kassigner_fw::ui::color::TEXT_DIM;
    for (totals, rows) in totals_drawn() {
        for (counted, (counts, group)) in counted() {
            the_page_is(
                &format!("CONFIRM SEND?, {rows:?}, {counted:?}"),
                184,
                |b, scale, kit| review::draw_confirm(b, scale, kit, &totals, &counted),
                |b, scale, kit| {
                    totals_say(b, scale, kit, &totals, (72, 14), rows);
                    note(b, scale, kit, 155, TEXT_DIM, counts);
                    if let Some((said, ink)) = group {
                        note(b, scale, kit, 176, ink, said);
                    }
                },
            );
        }
    }
}

/// **An output's page draws its amount and its whole address**, every line
/// of it, whoever it pays.
#[test]
fn an_outputs_page_draws_its_amount_and_whole_address() {
    use kassigner_fw::ui::color::TEXT_DIM;
    for w in whose() {
        let (address, lines) = if w.script {
            (
                REVIEW_P2SH,
                [
                    "kaspa:prmr0h7fcx5z8n9aq",
                    "jt4lrx0f4tmy92u0ftck3sp",
                    "qtqka9833jepjqzv0u403",
                ],
            )
        } else {
            (
                REVIEW_ADDRESS,
                [
                    "kaspa:qz20g2ugrrm629fnn",
                    "vmfjpsjlx9zu2f2zj828wwp",
                    "v9gvxcnajl0qs36s8hfkl",
                ],
            )
        };
        assert_eq!(lines.concat(), address, "the lines are the address");
        let shown = review::Shown::Output {
            number: 2,
            value: AMOUNT,
            address,
            script: w.script,
            change: w.change,
        };
        the_page_is(
            &format!("OUTPUT 2, {:?}, script {}", w.change, w.script),
            210,
            |b, scale, kit| review::draw(b, scale, kit, &shown, (2, 3)),
            |b, scale, kit| {
                let number = "1,234.50000000";
                let gap = kit.body.width(" ");
                let wide =
                    review::amount_width(scale, kit.title, number) + gap + kit.body.width("KAS");
                let (x, y) = (scale.x(160) - wide / 2, scale.y(76));
                let spacing = scale.len(review::DIGIT_GAP);
                let n = b.text_spaced(kit.title, x, y, w.amount, number, spacing);
                b.text(kit.body, x + n + gap, y, TEXT_DIM, "KAS");
                note(b, scale, kit, 100, ACCENT, w.line);
                let top = if w.line.is_empty() { 120 } else { 132 };
                address_says(b, scale, kit, top, &lines);
            },
        );
    }
}

/// **LOCK TIME draws the lock and whether it binds**: one that does says no
/// block takes the transaction before it, one every input's sequence turns
/// off says it is ignored.
#[test]
fn a_lock_time_draws_whether_it_binds() {
    use kassigner_fw::ui::color::{ORANGE, TEXT_DIM};
    for (value, said) in [
        (412_345_678, "DAA score 412,345,678"),
        (1_798_761_599_000, "31/12/2026 23:59:59 UTC"),
    ] {
        for (ignored, lead, ink, under, under_ink) in [
            (
                false,
                "Valid only after",
                ORANGE,
                "Until then no block can take it",
                TEXT_DIM,
            ),
            (
                true,
                "Set to",
                TEXT_DIM,
                "Ignored: every input is final",
                ACCENT,
            ),
        ] {
            the_page_is(
                &format!("LOCK TIME {said}, ignored {ignored}"),
                210,
                |b, scale, kit| {
                    let shown = review::Shown::LockTime { value, ignored };
                    review::draw(b, scale, kit, &shown, (2, 3));
                },
                |b, scale, kit| {
                    note(b, scale, kit, 96, TEXT_DIM, lead);
                    b.text_centered(kit.title, scale.x(160), scale.y(126), ink, said);
                    note(b, scale, kit, 164, under_ink, under);
                },
            );
        }
    }
}

/// **SAVINGS CARD draws what the unit does with the card**, claim it as its
/// owner or recover it as its recovery wallet, when it opens, its whole
/// address, and whose the other key is.
#[test]
fn a_savings_card_draws_what_is_done_with_it() {
    use kassigner_fw::ui::color::{ORANGE, TEXT_DIM};
    let lines = [
        "kaspa:ppx4y2gfned75sa9w",
        "64fw7rjumtng5yyzs4s4vmr",
        "v6appfgut0jcv5q4pg9pg",
    ];
    assert_eq!(lines.concat(), CARD, "the lines are the address");
    for (recover, utxos, other, what, tail) in [
        (
            false,
            1,
            Some(CARD_RECOVERY),
            "Claim 1 UTXO, as owner",
            "Recovery: kaspa:qpx5k...73pmd",
        ),
        (false, 2, None, "Claim 2 UTXOs, as owner", "Recovery: none"),
        (
            true,
            2,
            Some(CARD_OWNER),
            "Recover 2 UTXOs, as recovery",
            "Owner: kaspa:qqdcf...pk9q3",
        ),
    ] {
        let shown = review::Shown::Card {
            address: CARD,
            unlock: 1_798_761_600_000,
            utxos,
            recover,
            other,
        };
        the_page_is(
            what,
            212,
            |b, scale, kit| review::draw(b, scale, kit, &shown, (1, 3)),
            |b, scale, kit| {
                note(b, scale, kit, 78, ACCENT, what);
                note(b, scale, kit, 100, ORANGE, "Opens 01/01/2027 00:00:00 UTC");
                address_says(b, scale, kit, 128, &lines);
                note(b, scale, kit, 206, TEXT_DIM, tail);
            },
        );
    }
}

/// **A covenant's page draws its whole id**, all 64 characters, under what
/// becomes of it: continued, ended, or started here.
#[test]
fn a_covenant_draws_its_whole_id() {
    use kassigner_fw::ui::color::{ORANGE, TEXT_DIM};
    let id = [
        "a3f91c07d2b84e6f5a1090",
        "c7e3d4b2a18f6e5d4c3b2a",
        "19087f6e5d4c3b2a7e41",
    ];
    for (spent, outputs, from, first, second) in [
        (
            2,
            0b011,
            None,
            ("Spends 2 UTXOs", ACCENT),
            ("Continues in outputs 1, 2", ACCENT),
        ),
        (
            1,
            0,
            None,
            ("Spends 1 UTXO", ACCENT),
            ("No output continues it", ORANGE),
        ),
        (
            0,
            0b010,
            Some(0),
            ("Starts in output 2", ORANGE),
            ("From input 1", TEXT_DIM),
        ),
    ] {
        let shown = review::Shown::Covenant {
            id: COVENANT_ID,
            spent,
            outputs,
            from,
        };
        the_page_is(
            &format!("a covenant, {}", second.0),
            210,
            |b, scale, kit| review::draw(b, scale, kit, &shown, (2, 3)),
            |b, scale, kit| {
                note(b, scale, kit, 78, first.1, first.0);
                note(b, scale, kit, 100, second.1, second.0);
                address_says(b, scale, kit, 136, &id);
            },
        );
    }
}

/// **A message's pages draw every line**: five a page, the fifth among them,
/// and what is left on the last, the first page while SIGN still waits for
/// the last to be shown.
#[test]
fn a_messages_pages_draw_every_line() {
    use kassigner_fw::ui::address;
    let text = "one\ntwo\nthree\nfour\nthe fifth line\nsix\nseven";
    let pages: [&[&str]; 2] = [
        &["one", "two", "three", "four", "the fifth line"],
        &["six", "seven"],
    ];
    assert_eq!(address::message_pages(text), pages.len());
    for (page, lines) in pages.iter().enumerate() {
        the_page_is(
            &format!("a message's page {}", page + 1),
            204,
            |b, scale, kit| {
                let live = page + 1 == pages.len();
                address::draw_message(b, scale, kit, text, (page, 2), (false, live));
            },
            |b, scale, kit| {
                for (i, line) in lines.iter().enumerate() {
                    let y = scale.y(64 + i as i32 * 26);
                    b.text_centered(kit.title, scale.x(160), y, TEXT, line);
                }
            },
        );
    }
}

/// **SIGN MESSAGE? draws the whole address that signs**, under the line that
/// says so and above its answers.
#[test]
fn sign_message_draws_the_whole_address() {
    use kassigner_fw::ui::address;
    use kassigner_fw::ui::color::TEXT_DIM;
    let lines = [
        "kaspa:qz20g2ugrrm629fnn",
        "vmfjpsjlx9zu2f2zj828wwp",
        "v9gvxcnajl0qs36s8hfkl",
    ];
    assert_eq!(lines.concat(), REVIEW_ADDRESS, "the lines are the address");
    the_page_is(
        "SIGN MESSAGE?",
        184,
        |b, scale, kit| {
            address::draw_ask(b, scale, kit, &dialog::sign_with(), REVIEW_ADDRESS);
        },
        |b, scale, kit| {
            note(b, scale, kit, 65, TEXT_DIM, "Sign with this address:");
            for (i, line) in lines.iter().enumerate() {
                let y = scale.y(108 + i as i32 * 26);
                b.text_centered(kit.title, scale.x(160), y, TEXT, line);
            }
        },
    );
}
