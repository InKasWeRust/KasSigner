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

//! The S3's eFuse registers decoded, without a chip.
//!
//! What the fuses mean is tested in `kassigner-hal`'s
//! `tests/provisioning.rs`; what is the S3's own is where each fuse sits.
//! Each case sets one bit or field in otherwise zero registers and checks
//! that exactly the fuse the TRM puts there changes: a wrong address or
//! shift reads a real fuse as another, and looks fine until measured.

use kassigner_hal::provisioning::{Holes, KeyBlock, Reading, Verdict, KEY_BLOCKS, PURPOSE_DIGEST};
use kassigner_hal_esp32s3::efuse::{
    decode, rd_key_data, rd_repeat_data, rd_repeat_err, rd_rs_err, Words, RD_WR_DIS,
};

/// All-zero registers: a factory-blank S3, its USB Serial/JTAG fuse present
/// and unburned.
fn zero() -> Reading {
    Reading {
        usb_serial_off: Some(false),
        ..Reading::default()
    }
}

/// Registers with one bit of one `RD_REPEAT_DATAn` set.
fn repeat_bit(n: usize, bit: u32) -> Words {
    let mut w = Words::default();
    w.repeat[n] = 1 << bit;
    w
}

#[test]
fn zero_registers_are_a_blank_chip() {
    assert_eq!(decode(&Words::default()), zero());
}

/// Each single-bit fuse is where TRM Registers 5.13 to 5.16 put it, and
/// setting it changes that fuse only.
#[test]
fn each_fuse_bit_is_where_the_trm_puts_it() {
    type Case = (&'static str, usize, u32, fn(&mut Reading));
    let cases: [Case; 13] = [
        ("DIS_FORCE_DOWNLOAD", 0, 12, |r| r.force_download_off = true),
        ("DIS_PAD_JTAG", 0, 19, |r| r.pad_jtag_off = true),
        ("SECURE_BOOT_KEY_REVOKE0", 1, 21, |r| r.revoked[0] = true),
        ("SECURE_BOOT_KEY_REVOKE1", 1, 22, |r| r.revoked[1] = true),
        ("SECURE_BOOT_KEY_REVOKE2", 1, 23, |r| r.revoked[2] = true),
        ("SECURE_BOOT_EN", 2, 20, |r| r.secure_boot = true),
        ("SECURE_BOOT_AGGRESSIVE_REVOKE", 2, 21, |r| {
            r.aggressive_revoke = true
        }),
        ("DIS_USB_JTAG", 2, 22, |r| r.usb_jtag_off = true),
        ("DIS_USB_SERIAL_JTAG", 2, 23, |r| {
            r.usb_serial_off = Some(true)
        }),
        ("DIS_DOWNLOAD_MODE", 3, 0, |r| r.download_off = true),
        ("DIS_LEGACY_SPI_BOOT", 3, 1, |r| r.direct_boot_off = true),
        ("ENABLE_SECURITY_DOWNLOAD", 3, 5, |r| {
            r.secure_download = true
        }),
        // A neighbour that must read as nothing: bit 4 is not a fuse this
        // module reads.
        ("DIS_USB_SERIAL_JTAG_DOWNLOAD_MODE", 3, 4, |_| ()),
    ];
    for (name, n, bit, expect) in cases {
        let mut want = zero();
        expect(&mut want);
        assert_eq!(decode(&repeat_bit(n, bit)), want, "{name}");
    }
}

/// **An error the chip reports in a fuse that is read makes the reading a
/// misread, and no other does:** the bit where the header puts the fuse, or
/// a key block's `FAIL`. A byte put right (`ERR_NUM`), another fuse and
/// another block count for nothing.
#[test]
fn the_error_bits_that_count_are_the_ones_of_the_fuses_read() {
    let judged: [&[u32]; 4] = [
        &[12, 16, 17, 18, 19],
        &[21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31],
        &[
            0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 20, 21, 22, 23,
        ],
        &[0, 1, 5],
    ];
    for (n, judged) in judged.iter().enumerate() {
        for bit in 0..32 {
            let mut w = Words::default();
            w.errors[n] = 1 << bit;
            let r = decode(&w);
            assert_eq!(r.misread, judged.contains(&bit), "ERR{n} bit {bit}");
            assert_eq!(
                Reading {
                    misread: false,
                    ..r
                },
                zero()
            );
        }
    }
    // KEY0 to KEY4 are BLOCK4 to BLOCK8, the fourth nibble up; KEY5 is
    // BLOCK9, the first of the next register.
    for (n, judged) in [&[15, 19, 23, 27, 31][..], &[3]].iter().enumerate() {
        for bit in 0..32 {
            let mut w = Words::default();
            w.key_errors[n] = 1 << bit;
            assert_eq!(decode(&w).misread, judged.contains(&bit), "RS{n} bit {bit}");
        }
    }
}

/// `SOFT_DIS_JTAG` is three bits, 18:16, and an odd count of them disables.
#[test]
fn soft_jtag_counts_its_bits() {
    for (field, off) in [
        (0b000, false),
        (0b001, true),
        (0b010, true),
        (0b011, false),
        (0b100, true),
        (0b111, true),
    ] {
        let mut w = Words::default();
        w.repeat[0] = field << 16;
        assert_eq!(decode(&w).soft_jtag_off, off, "{field:03b}");
    }
    // The bits on either side are other fuses.
    assert!(!decode(&repeat_bit(0, 15)).soft_jtag_off);
    assert!(!decode(&repeat_bit(0, 19)).soft_jtag_off);
}

/// The six key purposes are four bits each where Registers 5.14 and 5.15
/// put them: 0 and 1 in `DATA1`'s top byte, 2 to 5 in `DATA2`'s low half.
#[test]
fn the_key_purposes_are_where_the_trm_puts_them() {
    let mut w = Words::default();
    w.repeat[1] = (9 << 24) | (10 << 28);
    w.repeat[2] = 11 | (1 << 4) | (2 << 8) | (3 << 12);
    let r = decode(&w);
    let purposes = r.keys.map(|k| k.purpose);
    assert_eq!(purposes, [9, 10, 11, 1, 2, 3]);
    // Nothing else read from those nibbles.
    assert_eq!(
        Reading {
            keys: [KeyBlock::default(); KEY_BLOCKS],
            ..r
        },
        zero()
    );
}

/// `WR_DIS` locks what Tables 5-1 and 5-3 say: bit 0 the read-disable
/// field, bits 8 to 13 the purposes, bits 23 to 28 the key data.
#[test]
fn write_protection_bits_are_where_the_trm_puts_them() {
    let w = Words {
        wr_dis: 1,
        ..Words::default()
    };
    assert_eq!(
        decode(&w),
        Reading {
            read_protect_locked: true,
            ..zero()
        }
    );
    for i in 0..KEY_BLOCKS {
        let purpose = decode(&Words {
            wr_dis: 1 << (8 + i),
            ..Words::default()
        });
        let data = decode(&Words {
            wr_dis: 1 << (23 + i),
            ..Words::default()
        });
        for j in 0..KEY_BLOCKS {
            assert_eq!(
                purpose.keys[j].purpose_locked,
                i == j,
                "purpose {i}, block {j}"
            );
            assert!(!purpose.keys[j].locked);
            assert_eq!(data.keys[j].locked, i == j, "data {i}, block {j}");
            assert!(!data.keys[j].purpose_locked);
        }
    }
}

/// A key block counts as written when any of its eight words has a bit set,
/// and only that block; its bits are counted across all eight words.
#[test]
fn any_set_bit_writes_only_its_own_block() {
    for i in 0..KEY_BLOCKS {
        for word in [0, 7] {
            let mut w = Words::default();
            w.keys[i][word] = 1 << 31;
            let r = decode(&w);
            for j in 0..KEY_BLOCKS {
                assert_eq!(r.keys[j].written(), i == j, "block {i} word {word}");
                assert_eq!(r.keys[j].bits, u32::from(i == j), "block {i} word {word}");
            }
        }
        let mut w = Words::default();
        w.keys[i] = [0xFFFF_FFFF, 0, 0, 0, 0, 0, 0, 0x8000_0001];
        assert_eq!(decode(&w).keys[i].bits, 34, "block {i}");
    }
}

/// **Every register is read where the module's notes put it**: the eFuse
/// controller at `0x6000_7000`, `WR_DIS` at `0x002C`, `REPEAT_DATA0` to
/// `DATA3` from `0x0030`, and `KEYn`'s eight words from `0x009C + 0x20 * n`.
/// The addresses are written out here, not worked out from the code's.
#[test]
fn the_registers_are_where_the_notes_put_them() {
    assert_eq!(RD_WR_DIS, 0x6000_702C);
    assert_eq!(
        [0, 1, 2, 3].map(rd_repeat_data),
        [0x6000_7030, 0x6000_7034, 0x6000_7038, 0x6000_703C]
    );
    assert_eq!(
        [0, 1, 2, 3].map(rd_repeat_err),
        [0x6000_717C, 0x6000_7180, 0x6000_7184, 0x6000_7188]
    );
    assert_eq!([0, 1].map(rd_rs_err), [0x6000_71C0, 0x6000_71C4]);
    let first = [
        0x6000_709C,
        0x6000_70BC,
        0x6000_70DC,
        0x6000_70FC,
        0x6000_711C,
        0x6000_713C,
    ];
    for (i, first) in first.into_iter().enumerate() {
        let words = [0, 1, 2, 3, 4, 5, 6, 7].map(|n| rd_key_data(i, n));
        let offsets = [0x00, 0x04, 0x08, 0x0C, 0x10, 0x14, 0x18, 0x1C];
        assert_eq!(words, offsets.map(|o| first + o), "KEY{i}");
    }
}

/// End to end: a Waveshare unit's registers, as its fuse summary read them,
/// decode to its verdict, download mode open; with secure download burned,
/// provisioned.
#[test]
fn the_waveshare_registers_decode_to_its_verdict() {
    let digest = [0xb136_7b78; 8];
    let mut w = Words {
        // Every purpose write-protected, no key data locked.
        wr_dis: 0b11_1111 << 8,
        repeat: [
            1 << 19,
            (1 << 23) | (u32::from(PURPOSE_DIGEST) << 24) | (u32::from(PURPOSE_DIGEST + 1) << 28),
            (1 << 20) | (1 << 22),
            0,
        ],
        keys: [digest, digest, [0; 8], [0; 8], [0; 8], [0; 8]],
        ..Words::default()
    };
    let r = decode(&w);
    let download = Holes {
        key_slot: false,
        jtag: false,
        download: true,
    };
    assert_eq!(r.verdict(), Verdict::Holes(download));
    w.repeat[3] = 1 << 5;
    // One key in two slots, as this unit has it, is one key.
    assert_eq!(decode(&w).verdict(), Verdict::Provisioned);
    // The last bit of the last word is part of the key.
    w.keys[1][7] ^= 1;
    assert_eq!(decode(&w).verdict(), Verdict::Keys(2));
}

/// **A stranger's digest burned beside the owner's never reads as a unit
/// with one key**, from the registers to the verdict: waiting in a block
/// that can still be pointed at the owner's slot, or held by a slot of its
/// own.
#[test]
fn a_strangers_digest_is_not_passed_over() {
    const OWNER: [u32; 8] = [0x5555_5555; 8];
    const STRANGER: [u32; 8] = [0x3333_3333; 8];
    // Pad and USB JTAG off, Secure Boot on, Secure Download on.
    let closed = |purposes: u32, revoked: u32, wr_dis: u32| Words {
        wr_dis,
        repeat: [
            1 << 19,
            (purposes << 24) | (revoked << 21),
            (1 << 20) | (1 << 22),
            1 << 5,
        ],
        ..Words::default()
    };
    // KEY0 the stranger's, purpose 0 and writable; KEY1 the owner's, slot 0,
    // locked; slots 1 and 2 revoked.
    let mut w = closed(9 << 4, 0b110, (1 << 9) | (1 << 23) | (1 << 24));
    w.keys[0] = STRANGER;
    w.keys[1] = OWNER;
    assert_eq!(decode(&w).verdict().line(), "Open: key slot");
    // KEY0 the owner's in slot 0, KEY1 the stranger's in slot 1, locked;
    // slot 2 revoked.
    let mut w = closed(9 | (10 << 4), 0b100, (0b11 << 8) | (0b11 << 23));
    w.keys[0] = OWNER;
    w.keys[1] = STRANGER;
    assert_eq!(decode(&w).verdict().line(), "eFuse: 2 keys trusted");
}
