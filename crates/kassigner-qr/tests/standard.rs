// KasSigner — Air-gapped offline signing device for Kaspa
// Copyright (C) 2025-2026 KasSigner Project (kassigner@proton.me)
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Both directions against codes that are not ours: the `qrcode` crate draws
//! a code of any version and level, in any mode, with the mask we name, and
//! hands over its codewords, so a test can damage as many as it wants in
//! each block. What we draw must be that code, module by module; what it
//! draws, damaged as far as the standard repairs, we must read.

use kassigner_qr::{
    byte_capacity, encode_at, encode_numeric, numeric_capacity, select_version_numeric,
    DecodeError, Decoder, QrMatrix, Scratch, MAX_VERSION,
};
use qrcode::bits::Bits;
use qrcode::canvas::{Canvas, MaskPattern};
use qrcode::{Color, EcLevel, Version};

/// The highest version the vendored decoder reads.
const LAST_READ: usize = 13;

const LEVELS: [EcLevel; 4] = [EcLevel::L, EcLevel::M, EcLevel::Q, EcLevel::H];

/// The standard's masks, 000 to 111.
const MASKS: [MaskPattern; 8] = [
    MaskPattern::Checkerboard,
    MaskPattern::HorizontalLines,
    MaskPattern::VerticalLines,
    MaskPattern::DiagonalLines,
    MaskPattern::LargeCheckerboard,
    MaskPattern::Fields,
    MaskPattern::Diamonds,
    MaskPattern::Meadow,
];

/// ISO/IEC 18004:2015, Table 9, versions 1 to 13, levels L, M, Q and H: the
/// blocks, and `r` of "(c, k, r)", the wrong codewords each may have and be
/// repaired.
const TABLE_9: [[(usize, usize); 4]; LAST_READ] = [
    [(1, 2), (1, 4), (1, 6), (1, 8)],
    [(1, 4), (1, 8), (1, 11), (1, 14)],
    [(1, 7), (1, 13), (2, 9), (2, 11)],
    [(1, 10), (2, 9), (2, 13), (4, 8)],
    [(1, 13), (2, 12), (4, 9), (4, 11)],
    [(2, 9), (4, 8), (4, 12), (4, 14)],
    [(2, 10), (4, 9), (6, 9), (5, 13)],
    [(2, 12), (4, 11), (6, 11), (6, 13)],
    [(2, 15), (5, 11), (8, 10), (8, 12)],
    [(4, 9), (5, 13), (8, 12), (8, 14)],
    [(4, 10), (5, 15), (8, 14), (11, 12)],
    [(4, 12), (8, 11), (10, 13), (11, 14)],
    [(4, 13), (9, 11), (12, 12), (16, 11)],
];

/// The same table's note b: the codes that keep some of their correction in
/// reserve, to notice a wrong repair.
const KEEPS_A_RESERVE: [(usize, usize); 6] = [(1, 0), (1, 1), (1, 2), (1, 3), (2, 0), (3, 0)];

/// xorshift64: the tests' contents and places, the same at every run.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.next() as u8).collect()
    }
    fn digits(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| b'0' + self.below(10) as u8).collect()
    }
}

/// A square of modules, dark ones true.
#[derive(Clone, PartialEq)]
struct Code {
    n: usize,
    dark: Vec<bool>,
}

impl Code {
    /// The code of `data` and `ec`, codewords in the order they are drawn.
    fn drawn(version: usize, level: EcLevel, mask: usize, data: &[u8], ec: &[u8]) -> Self {
        let mut canvas = Canvas::new(Version::Normal(version as i16), level);
        canvas.draw_all_functional_patterns();
        canvas.draw_data(data, ec);
        canvas.apply_mask(MASKS[mask]);
        let colors = canvas.into_colors();
        Code {
            n: 17 + 4 * version,
            dark: colors.iter().map(|&c| c == Color::Dark).collect(),
        }
    }

    /// The reference encoder's code of what `push` writes.
    fn of(
        version: usize,
        level: usize,
        mask: usize,
        push: impl FnOnce(&mut Bits) -> qrcode::QrResult<()>,
    ) -> Self {
        let (data, ec) = codewords(version, level, push);
        Self::drawn(version, LEVELS[level], mask, &data, &ec)
    }

    fn ours(qr: &QrMatrix) -> Self {
        let side = qr.size;
        let dark = (0..side).flat_map(|y| (0..side).map(move |x| qr.get(x, y)));
        Code {
            n: usize::from(side),
            dark: dark.collect(),
        }
    }

    fn flip(&mut self, (x, y): (usize, usize)) {
        self.dark[y * self.n + x] ^= true;
    }

    /// Drawn 4 pixels a module with 4 modules of white, and read.
    fn read(&self) -> Result<Vec<u8>, DecodeError> {
        let (scale, quiet) = (4, 4);
        let w = (self.n + 2 * quiet) * scale;
        let mut px = vec![0xFFu8; w * w];
        for y in 0..self.n * scale {
            for x in 0..self.n * scale {
                if self.dark[y / scale * self.n + x / scale] {
                    px[(y + quiet * scale) * w + x + quiet * scale] = 0;
                }
            }
        }
        let mut out = vec![0u8; 3000];
        let mut scratch = Scratch::new();
        let got = Decoder::new(&mut scratch).decode(w, w, 8, &mut px, &mut out)?;
        assert_eq!(usize::from(got.version) * 4 + 17, self.n);
        out.truncate(got.len);
        Ok(out)
    }
}

/// The codewords of what `push` writes, data and correction, interleaved.
fn codewords(
    version: usize,
    level: usize,
    push: impl FnOnce(&mut Bits) -> qrcode::QrResult<()>,
) -> (Vec<u8>, Vec<u8>) {
    let v = Version::Normal(version as i16);
    let mut bits = Bits::new(v);
    push(&mut bits).unwrap();
    bits.push_terminator(LEVELS[level]).unwrap();
    qrcode::ec::construct_codewords(&bits.into_bytes(), v, LEVELS[level]).unwrap()
}

/// The most bytes a code of `version` and `level` holds in byte mode.
fn room(version: usize, level: usize) -> usize {
    let bits = Bits::new(Version::Normal(version as i16));
    let length_field = if version < 10 { 8 } else { 16 };
    (bits.max_len(LEVELS[level]).unwrap() - 4 - length_field) / 8
}

/// Change `wrong` codewords of block `block` of `blocks`, each to another
/// value and no two the same one.
fn damage(
    r: &mut Rng,
    (data, ec): &mut (Vec<u8>, Vec<u8>),
    (block, blocks): (usize, usize),
    wrong: usize,
) {
    // Blocks one data codeword longer come last, and that codeword after
    // everything the others have.
    let (short, long) = (data.len() / blocks, data.len() % blocks);
    let mut places: Vec<usize> = (0..data.len() + ec.len())
        .filter(|&k| {
            let of = if k >= data.len() {
                (k - data.len()) % blocks
            } else if k >= short * blocks {
                blocks - long + k - short * blocks
            } else {
                k % blocks
            };
            of == block
        })
        .collect();
    for _ in 0..wrong {
        let k = places.swap_remove(r.below(places.len()));
        let change = 1 + r.below(255) as u8;
        if k < data.len() {
            data[k] ^= change;
        } else {
            ec[k - data.len()] ^= change;
        }
    }
}

/// As many wrong codewords in every block as the standard repairs, at every
/// version the decoder reads and every level: the code reads.
#[test]
fn a_code_damaged_as_far_as_the_standard_allows_reads() {
    let mut r = Rng(0x5EED_0001);
    let mut missed = Vec::new();
    for version in 1..=LAST_READ {
        for level in 0..4 {
            let (blocks, most) = TABLE_9[version - 1][level];
            for _ in 0..4 {
                let data = r.bytes(room(version, level));
                let mut words = codewords(version, level, |b| b.push_byte_data(&data));
                for block in 0..blocks {
                    damage(&mut r, &mut words, (block, blocks), most);
                }
                let mask = r.below(8);
                let code = Code::drawn(version, LEVELS[level], mask, &words.0, &words.1);
                if code.read().as_ref() != Ok(&data) {
                    missed.push(format!("{version}-{:?}", LEVELS[level]));
                }
            }
        }
    }
    assert!(missed.is_empty(), "not read: {missed:?}");
}

/// One wrong codeword more than that, where the standard keeps a reserve:
/// the code is refused, though the arithmetic could still repair some.
#[test]
fn a_code_damaged_past_what_the_standard_allows_is_refused() {
    let mut r = Rng(0x5EED_0002);
    let mut read = Vec::new();
    for (version, level) in KEEPS_A_RESERVE {
        let (blocks, most) = TABLE_9[version - 1][level];
        assert_eq!(blocks, 1);
        for _ in 0..32 {
            let data = r.bytes(room(version, level));
            let mut words = codewords(version, level, |b| b.push_byte_data(&data));
            damage(&mut r, &mut words, (0, 1), most + 1);
            let code = Code::drawn(version, LEVELS[level], r.below(8), &words.0, &words.1);
            match code.read() {
                Err(DecodeError::Unreadable) => {}
                other => read.push(format!(
                    "{version}-{:?}, the right bytes: {}",
                    LEVELS[level],
                    other == Ok(data)
                )),
            }
        }
    }
    read.dedup();
    assert!(read.is_empty(), "read: {read:#?}");
}

/// A version 1-L code whose data codewords hold `fields`, each a value and
/// its bits, for what no encoder writes. The rest is zeros, a terminator
/// first.
fn of_fields(fields: &[(u32, usize)]) -> Code {
    let mut data = vec![0u8; 19];
    let mut at = 0;
    for &(value, bits) in fields {
        for bit in (0..bits).rev() {
            data[at / 8] |= ((value >> bit & 1) as u8) << (7 - at % 8);
            at += 1;
        }
    }
    let version = Version::Normal(1);
    let (data, ec) = qrcode::ec::construct_codewords(&data, version, EcLevel::L).unwrap();
    Code::drawn(1, EcLevel::L, 0, &data, &ec)
}

/// Three digits, two or one, and two letters or one, are stored as a number
/// with room for more than they can be: the largest reads, and one more is
/// refused, as is all the room holds.
#[test]
fn a_group_over_its_largest_value_is_refused() {
    // Mode and its bits, the length field's, the characters, the bits they
    // take, the largest value, and what it reads as.
    let groups = [
        (1, 10, 3, 10, 999, "999"),
        (1, 10, 2, 7, 99, "99"),
        (1, 10, 1, 4, 9, "9"),
        (2, 9, 2, 11, 45 * 45 - 1, "::"),
        (2, 9, 1, 6, 44, ":"),
    ];
    for (mode, length, count, bits, largest, text) in groups {
        let read = |value| of_fields(&[(mode, 4), (count, length), (value, bits)]).read();
        assert_eq!(read(largest), Ok(text.into()), "{largest} in {bits} bits");
        for value in [largest + 1, (1 << bits) - 1] {
            assert_eq!(
                read(value),
                Err(DecodeError::Unreadable),
                "{value} in {bits} bits"
            );
        }
    }
}

impl Code {
    /// The standard's penalty for a mask, 7.8.3: runs of five and more,
    /// blocks of two by two, patterns like a finder's, and how far the dark
    /// modules are from half, as our encoder counts it, by whole per cent.
    fn penalty(&self) -> usize {
        let n = self.n;
        let rows = (0..n).map(|y| self.dark[y * n..(y + 1) * n].to_vec());
        let columns = (0..n).map(|x| (0..n).map(|y| self.dark[y * n + x]).collect());
        let lines: Vec<Vec<bool>> = rows.chain(columns).collect();
        let mut points = 0;
        for line in &lines {
            for run in line.chunk_by(|a, b| a == b) {
                if run.len() >= 5 {
                    points += run.len() - 2;
                }
            }
            // The white around the code counts as light.
            let around = [false; 4];
            let line = [&around[..], line, &around].concat();
            for at in 4..=line.len() - 11 {
                let light = |from: usize| line[from..from + 4] == around;
                if line[at..at + 7] == [true, false, true, true, true, false, true]
                    && (light(at - 4) || light(at + 7))
                {
                    points += 40;
                }
            }
        }
        for pair in lines[..n].windows(2) {
            for x in 1..n {
                if [pair[0][x], pair[1][x - 1], pair[1][x]] == [pair[0][x - 1]; 3] {
                    points += 3;
                }
            }
        }
        let dark = self.dark.iter().filter(|&&d| d).count();
        points + (dark * 100 / (n * n)).abs_diff(50) / 5 * 10
    }
}

/// `ours` is the reference encoder's code of what `push` writes, at level L
/// and under the mask with the lowest penalty: every module.
fn is_the_reference(what: &str, ours: &QrMatrix, push: impl Fn(&mut Bits) -> qrcode::QrResult<()>) {
    let version = (usize::from(ours.size) - 17) / 4;
    let best = (0..8)
        .map(|mask| Code::of(version, 0, mask, &push))
        .min_by_key(Code::penalty)
        .unwrap();
    assert!(Code::ours(ours) == best, "{what}, version {version}");
}

/// What we draw is what the reference encoder draws, module by module, in
/// byte mode: every version, empty, full, and at lengths between, with no
/// pad codeword, one, two, three and many.
#[test]
fn bytes_are_drawn_as_the_reference_draws_them() {
    let mut r = Rng(0x5EED_0003);
    for version in 1..=MAX_VERSION {
        let full = byte_capacity(version).unwrap();
        for len in [0, 1, 2, full / 2, full - 3, full - 2, full - 1, full] {
            let data = r.bytes(len);
            is_the_reference(
                &format!("{len} bytes"),
                &encode_at(&data, version).unwrap(),
                |b| b.push_byte_data(&data),
            );
        }
    }
}

/// The same for digits, at the lengths that begin and fill each version, and
/// at each remainder of three.
#[test]
fn digits_are_drawn_as_the_reference_draws_them() {
    let mut r = Rng(0x5EED_0004);
    let mut first = 1;
    for version in 1..=MAX_VERSION {
        let full = numeric_capacity(version).unwrap();
        for len in [first, first + 1, first + 2, full - 2, full - 1, full] {
            assert_eq!(select_version_numeric(len), Some(version));
            let data = r.digits(len);
            is_the_reference(
                &format!("{len} digits"),
                &encode_numeric(&data).unwrap(),
                |b| b.push_numeric_data(&data),
            );
        }
        first = full + 1;
    }
}

/// What each version holds at level L is what the reference encoder fits in
/// it: that much, and not one more.
#[test]
fn a_version_holds_what_the_reference_fits_in_it() {
    let fits = |version: u8, push: &dyn Fn(&mut Bits) -> qrcode::QrResult<()>| {
        let mut bits = Bits::new(Version::Normal(version.into()));
        push(&mut bits).is_ok() && bits.push_terminator(EcLevel::L).is_ok()
    };
    for version in 1..=MAX_VERSION {
        let bytes = vec![0x5A; byte_capacity(version).unwrap() + 1];
        let digits = vec![b'7'; numeric_capacity(version).unwrap() + 1];
        assert!(fits(version, &|b| b.push_byte_data(&bytes[1..])));
        assert!(!fits(version, &|b| b.push_byte_data(&bytes)));
        assert!(fits(version, &|b| b.push_numeric_data(&digits[1..])));
        assert!(!fits(version, &|b| b.push_numeric_data(&digits)));
    }
}

/// Every kind of segment the decoder takes is read: digits, letters, bytes,
/// kanji, and a mark of the character set in each of its three lengths, which
/// adds nothing to the text. At the versions either side of
/// where the length fields widen, and the last one read.
#[test]
fn every_kind_of_segment_is_read() {
    // Kanji as Shift JIS, both of its ranges.
    const KANJI: &[u8] = b"\x93\x5f\xe4\xaa\x81\x40\x9f\xfc\xe0\x40\xea\xa4";
    for version in [2, 9, 10, LAST_READ] {
        let read = |push: &dyn Fn(&mut Bits) -> qrcode::QrResult<()>| {
            Code::of(version, 0, 3, push).read().unwrap()
        };
        assert_eq!(read(&|b| b.push_numeric_data(b"00730")), b"00730");
        let letters = b"KASPA: 0123 $%*+-./ XYZ";
        assert_eq!(read(&|b| b.push_alphanumeric_data(letters)), letters);
        assert_eq!(read(&|b| b.push_kanji_data(KANJI)), KANJI);
        for set in [26, 127, 128, 16_383, 16_384, 999_999] {
            let marked = read(&|b| {
                b.push_eci_designator(set)?;
                b.push_byte_data(b"kaspa")
            });
            assert_eq!(marked, b"kaspa", "set {set}");
        }
        let mixed = read(&|b| {
            b.push_alphanumeric_data(b"A-1")?;
            b.push_numeric_data(b"42")?;
            b.push_kanji_data(&KANJI[..2])?;
            b.push_byte_data(b"z")
        });
        assert_eq!(mixed, b"A-142\x93\x5fz");
    }
}

/// The two copies of the 15 format bits, 7.9.1: where bit 0, the last, to
/// bit 14 are drawn.
fn format_places(n: usize) -> [[(usize, usize); 15]; 2] {
    let first = std::array::from_fn(|bit| match bit {
        0..=5 => (8, bit),
        6 | 7 => (8, bit + 1),
        8 => (7, 8),
        _ => (14 - bit, 8),
    });
    let second = std::array::from_fn(|bit| match bit {
        0..=7 => (n - 1 - bit, 8),
        _ => (8, n - 15 + bit),
    });
    [first, second]
}

/// Up to 3 wrong bits in one copy of the format, with the other past repair,
/// and the code reads, whichever copy it is; with both past repair it does
/// not. Every level and mask.
#[test]
fn either_copy_of_the_format_is_enough() {
    /// Four bits that no valid sequence comes within 3 of, wherever added.
    const PAST_REPAIR: [usize; 4] = [0, 4, 6, 7];
    for level in 0..4 {
        for mask in 0..8 {
            let clean = Code::of(2, level, mask, |b| b.push_byte_data(b"format"));
            let read = |first: &[usize], second: &[usize]| {
                let mut code = clean.clone();
                let places = format_places(code.n);
                first.iter().for_each(|&bit| code.flip(places[0][bit]));
                second.iter().for_each(|&bit| code.flip(places[1][bit]));
                code.read()
            };
            for wrong in [&[][..], &[11], &[2, 13], &[1, 9, 14], &[0, 10, 12]] {
                assert_eq!(read(wrong, &PAST_REPAIR), Ok(b"format".into()));
                assert_eq!(read(&PAST_REPAIR, wrong), Ok(b"format".into()));
            }
            assert_eq!(
                read(&PAST_REPAIR, &PAST_REPAIR),
                Err(DecodeError::Unreadable)
            );
        }
    }
}

/// Past version 13 no code is looked for, however clear: the crate's
/// documentation says so, and so do the SDK packages'.
#[test]
fn a_code_past_version_13_is_not_found() {
    let text = b"kassigner-qr, the same text in both";
    let of = |version| Code::of(version, 0, 5, |b| b.push_byte_data(text));
    assert_eq!(of(LAST_READ).read(), Ok(text.into()));
    for version in [LAST_READ + 1, 20, 40] {
        assert_eq!(of(version).read(), Err(DecodeError::NotFound), "{version}");
    }
}
