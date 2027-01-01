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

//! The wipe probe: the unit searches its own memory for the test seed's
//! values and says how many of each it found. Behind the `wipeprobe`
//! feature, never in a shipped image.
//!
//! For a locked unit, whose memory nothing reads over USB, through JTAG or
//! download mode: on an unlocked one the same question is answered by
//! reading its RAM over JTAG, which is how the wipe and the delete were
//! measured on the M5 (20 December 2026).
//!
//! The values are those of two fixed seeds: a published BIP39 test vector
//! (entropy `7f` thirty-two times) with no passphrase, and the same words with
//! the passphrase the published vectors use, `TREZOR`. Anyone can load them:
//!
//! ```text
//! legal winner thank year wave sausage worth useful
//! legal winner thank year wave sausage worth useful
//! legal winner thank year wave sausage worth title
//! ```
//!
//! Their fingerprints are `0d9250da` with no passphrase and `e5ddd654` with
//! it. Everyone knows them: they must never hold funds. **Load only those two
//! on a `wipeprobe` build**: any other is not searched for, and the console
//! stays open on a provisioned unit too.
//!
//! # Loading both
//!
//! 1. Load the words with no passphrase and wait for the control sweep: the
//!    first set is found.
//! 2. Load the words again, typing `TREZOR`, in capitals, both times the
//!    passphrase is asked, and wait for the next control: the second set is
//!    found. The first is down to the words and its fingerprint, as only the
//!    seed in use keeps its keys worked out.
//! 3. Delete both seeds, or wipe the unit: nothing of either is found.
//!
//! From `firmware/kassigner-signer`, through the aliases in its
//! `.cargo/config.toml`: `m5-wipeprobe`, `ws-af-wipeprobe` and
//! `ws-ff-wipeprobe` flash an unlocked unit; the same names ending in
//! `-build`, with `p4-wipeprobe-build` and `p4v3-wipeprobe-build`, only
//! build, for an image to be signed with a locked unit's key and written
//! over its firmware.
//!
//! # When it sweeps
//!
//! - 60 seconds after a seed is loaded, as the control: what is expected must
//!   be found then, or the probe proves nothing. Another seed loaded in that
//!   time starts it again, so the control runs with both held. Changing the
//!   seed in use does not, nor does loading one already held, and its keys
//!   are worked out afresh: leave the unit alone until the control has run.
//! - When the last seed is deleted.
//! - After a full wipe, the logo's or the idle one, once the new flow stands.
//!
//! # What it sweeps
//!
//! The main stack whole, which holds the flow and everything its steps ran
//! in; core 1's stack, once the camera has been off for two seconds (with
//! it on, or just off, the decoder may still be writing or clearing there,
//! and a count would mean nothing: the line says "not swept"); the byte
//! buffers lent to the flow, and the pump's keys; and the two scan buffers,
//! where a payload sent in frames passes, a seed's words as text among them (a
//! SeedQR is one code, and never enters them). A fingerprint is four bytes,
//! which large buffers hold by chance: it is searched for in the stacks
//! only.
//!
//! The buffers in PSRAM are read through the cache, which is what the
//! firmware itself sees, not the memory chip read directly; only the P4's
//! scan buffers are read past it.
//!
//! The P4's internal RAM has a cache in front too, and a zero there can hide
//! what memory still holds. So on the P4 each sweep starts with memory
//! itself: both stacks and the decoder's two buffers, read past the cache.
//! It comes first because the search through the cache pushes older lines
//! out to memory, which would do the firmware's work for it. Before the
//! control, and only then, the probe writes the cache back, so that the
//! values are in memory to be found; after a delete or a wipe it leaves that
//! to the firmware, which is what is being checked.
//!
//! The decoder's own two buffers, the last code's bytes and its picture, are
//! not searched for a value: a SeedQR's picture is no value at all. They are
//! asked instead whether they hold only zeros, as they must once a code is
//! taken or its scan ends, and only while nothing is posted to core 1 and
//! the camera has been off for the same two seconds.
//!
//! Not swept: the camera's frames, the decoder's scratch, the Argon2id work
//! area, heap nothing holds, and three things lent to the flow where no seed
//! is put: the signatures, and the window and tables for a photo's picture.
//! And one blind spot no probe inside the unit can close: the sweep runs on
//! the stack it searches, so its own frames, a few hundred bytes just under
//! the loop's, write over whatever lay there.
//!
//! Nor does it find a value whose bytes are in another order: a passphrase
//! rearranged by the hashing, which works on it as words, last byte first in
//! this chip's memory, would be missed.
//!
//! # What it prints
//!
//! A line per value with its counts and the first address on the main
//! stack, never the bytes; for each set, how many of its values were found
//! and how many are expected; then how long the sweep took: the loop stands
//! still meanwhile, the watchdog fed between values.
//!
//! Of a set's 12, 10 are expected while its seed is in use: the BIP39 seed
//! and the master key are not kept once the wallet is open. While it is held
//! and another is in use, two: its fingerprint, and the words or the
//! passphrase. None after the last delete or a wipe. The words are both
//! seeds', and counted in the first set only: with the second seed held
//! alone, that set finds them.
//!
//! The words in the forms they come and go in are apart: a stretch of them
//! as text and as a SeedQR's digits, and a compact SeedQR's bytes. The flow
//! holds the words as numbers, so none of these is expected, in a control
//! either, unless a screen that shows or takes the words is up when it runs.
//!
//! Then one line for the decoder's two buffers, each "only zeros" or how
//! many bytes are not, in a control too; or "not judged", while core 1 may
//! be working.
//!
//! On the P4 the same comes first for memory itself, on lines that say "in
//! memory". Those counts are of the stacks alone. In a control expect what
//! the lines after them find on the stacks; after the last delete or a wipe,
//! none, and only zeros. "The cache was NOT written back" in a control means
//! that its memory lines prove nothing.

use super::*;

#[cfg(feature = "p4")]
use kassigner_hal_esp32p4::decode_core;
#[cfg(any(feature = "m5stack", feature = "waveshare"))]
use kassigner_hal_esp32s3::decode_core;

/// After a seed is loaded, how long until the control sweep: time for the
/// wallet to open and the pump to pass its first keys.
const LOADED_US: u64 = 60_000_000;

/// After the camera goes off, how long until core 1's stack is swept: the
/// decoder's last job, and the clear of its stack after it, are over by
/// then.
const QUIET_US: u64 = 2_000_000;

/// A count on core 1's stack, or that it was not swept.
struct Core1(Option<u32>);

impl core::fmt::Display for Core1 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self.0 {
            Some(count) => write!(f, "{count}"),
            None => f.write_str("not swept"),
        }
    }
}

/// One of the two seeds, by what it leaves.
struct Set {
    /// What the console calls it.
    name: &'static str,
    /// Its values, by name: secrets first, then public ones.
    values: &'static [(&'static str, &'static [u8])],
    /// Its fingerprint, searched for in the stacks only.
    fingerprint: [u8; 4],
    /// How many of all these the other seed leaves too, held alone.
    shared: usize,
}

impl Set {
    /// How many are found while its seed is in use, the fingerprint among
    /// them.
    const IN_USE: usize = 10;
    /// And while it is held and another is in use.
    const STORED: usize = 2;

    /// How many the sweep should find, from the seeds the flow holds.
    fn expected<const N: usize>(&self, flow: &Flow<'_, N>) -> usize {
        let (rows, n) = flow.seed_rows();
        let held = &rows[..n];
        match held.iter().find(|s| s.fingerprint == self.fingerprint) {
            Some(seed) if seed.active => Self::IN_USE,
            Some(_) => Self::STORED,
            None if held.is_empty() => 0,
            None => self.shared,
        }
    }
}

/// The words with no passphrase.
const PLAIN: Set = Set {
    name: "no passphrase",
    values: PLAIN_VALUES,
    fingerprint: [0x0d, 0x92, 0x50, 0xda],
    // The word numbers.
    shared: 1,
};

/// The words with the passphrase `TREZOR`.
const PASSPHRASE: Set = Set {
    name: "passphrase",
    values: PASSPHRASE_VALUES,
    fingerprint: [0xe5, 0xdd, 0xd6, 0x54],
    shared: 0,
};

/// The words as they are shown, scanned or typed, not as they are kept: the
/// first four as text, the same four as a SeedQR's digits, and a compact
/// SeedQR whole.
const FORMS: &[(&str, &[u8])] = &[
    ("words as text", b"legal winner thank year"),
    ("words as SeedQR digits", b"1019201517902039"),
    ("compact SeedQR", &[0x7f; 32]),
];

const PLAIN_VALUES: &[(&str, &[u8])] = &[
    (
        "the 24 word numbers",
        &[
            0xfb, 0x03, 0xdf, 0x07, 0xfe, 0x06, 0xf7, 0x07, 0xbf, 0x07, 0xfd, 0x05, 0xef, 0x07,
            0x7f, 0x07, 0xfb, 0x03, 0xdf, 0x07, 0xfe, 0x06, 0xf7, 0x07, 0xbf, 0x07, 0xfd, 0x05,
            0xef, 0x07, 0x7f, 0x07, 0xfb, 0x03, 0xdf, 0x07, 0xfe, 0x06, 0xf7, 0x07, 0xbf, 0x07,
            0xfd, 0x05, 0xef, 0x07, 0x17, 0x07,
        ],
    ),
    (
        "BIP39 seed, first half",
        &[
            0x76, 0x19, 0x14, 0x47, 0x8e, 0xbf, 0x6f, 0xe1, 0x61, 0x85, 0x74, 0x93, 0x72, 0xe9,
            0x15, 0x49, 0x36, 0x1a, 0xf2, 0x2b, 0x38, 0x6d, 0xe4, 0x63, 0x22, 0xcf, 0x8b, 0x1b,
            0xa7, 0xe9, 0x2e, 0x80,
        ],
    ),
    (
        "master private key",
        &[
            0xe5, 0x67, 0x38, 0x77, 0x3f, 0x7e, 0xda, 0xdb, 0x03, 0xf9, 0x2d, 0x94, 0xbe, 0x84,
            0xe2, 0xde, 0xaf, 0x8b, 0xe6, 0xea, 0x1e, 0x84, 0xf3, 0x21, 0xa0, 0xb8, 0x12, 0xc5,
            0xe3, 0xe1, 0x9b, 0xf3,
        ],
    ),
    (
        "account key 44'",
        &[
            0x3b, 0xc4, 0x2a, 0xf1, 0x88, 0x65, 0xbe, 0x63, 0xc4, 0x51, 0xea, 0x34, 0x52, 0xe6,
            0x74, 0x23, 0x31, 0xf5, 0x38, 0x96, 0x86, 0x6d, 0x4b, 0x3e, 0x4c, 0x8b, 0xf4, 0xf1,
            0x56, 0x1e, 0xbf, 0x20,
        ],
    ),
    (
        "account key 45'",
        &[
            0x79, 0xce, 0xf8, 0xcd, 0x4d, 0x90, 0x9d, 0xf8, 0xb2, 0x1c, 0xe9, 0xbe, 0x01, 0x3d,
            0x85, 0x3b, 0x23, 0x65, 0x61, 0xfa, 0xa7, 0x19, 0x09, 0xec, 0xe9, 0x19, 0xc1, 0xb2,
            0x83, 0x92, 0x98, 0x75,
        ],
    ),
    (
        "account key 22'",
        &[
            0xe9, 0xfc, 0x66, 0xc5, 0x6d, 0xee, 0x1a, 0x6c, 0xe7, 0x9c, 0x6f, 0xeb, 0xf6, 0x4e,
            0x13, 0x72, 0x32, 0x80, 0xe2, 0x17, 0xc8, 0xc9, 0x0a, 0x5a, 0x1f, 0x74, 0xba, 0xd0,
            0x6f, 0xa1, 0x17, 0x76,
        ],
    ),
    (
        "account chain code 44'",
        &[
            0x11, 0xea, 0x64, 0x70, 0x12, 0x5e, 0xa0, 0xc2, 0xe8, 0x71, 0x31, 0xf2, 0xc4, 0x8f,
            0x29, 0x11, 0x21, 0x50, 0xe8, 0xb2, 0x25, 0x35, 0x56, 0xc9, 0x3b, 0x50, 0xce, 0xd5,
            0x44, 0x6f, 0x7c, 0x86,
        ],
    ),
    (
        "receive chain public key",
        &[
            0x04, 0x2b, 0x60, 0x4b, 0xfa, 0xe8, 0x43, 0x6d, 0xde, 0xec, 0x80, 0xc3, 0x14, 0x36,
            0x4f, 0xaf, 0xae, 0xee, 0x58, 0x82, 0x09, 0x72, 0x76, 0x83, 0xd0, 0xac, 0x72, 0x41,
            0x2d, 0x61, 0xb6, 0x41,
        ],
    ),
    (
        "receive chain chain code",
        &[
            0x31, 0x73, 0x9d, 0x36, 0x05, 0xfe, 0xc7, 0xfa, 0x7b, 0x66, 0x42, 0x39, 0x0d, 0x5b,
            0xcf, 0x38, 0x4c, 0x75, 0xf4, 0x62, 0x97, 0x04, 0x25, 0x52, 0x8b, 0x41, 0x1a, 0xf4,
            0x00, 0xf8, 0x11, 0x12,
        ],
    ),
    (
        "receive address 0 public key",
        &[
            0x53, 0xec, 0x74, 0x20, 0x22, 0xca, 0xe4, 0x24, 0x87, 0xfd, 0xad, 0xa9, 0x7f, 0xc1,
            0x11, 0x9f, 0x76, 0x2e, 0x48, 0xad, 0x76, 0x6c, 0x46, 0xef, 0xa4, 0xba, 0x3e, 0x5b,
            0x5c, 0x55, 0xc7, 0x6b,
        ],
    ),
    (
        "receive address 20 public key",
        &[
            0x64, 0xb2, 0x43, 0x65, 0x64, 0x06, 0x4a, 0xd0, 0x3c, 0xa1, 0xf2, 0x00, 0xd1, 0xee,
            0x41, 0x0d, 0x5b, 0xbf, 0x6a, 0x62, 0xd4, 0x88, 0xeb, 0xac, 0xec, 0x6b, 0xbc, 0x7f,
            0xb1, 0xef, 0xb5, 0x8a,
        ],
    ),
];

/// Worked out apart from this project's code. Its BIP39 seed and master key
/// are the published vector's.
const PASSPHRASE_VALUES: &[(&str, &[u8])] = &[
    ("the passphrase", b"TREZOR"),
    (
        "BIP39 seed, first half",
        &[
            0xbc, 0x09, 0xfc, 0xa1, 0x80, 0x4f, 0x7e, 0x69, 0xda, 0x93, 0xc2, 0xf2, 0x02, 0x8e,
            0xb2, 0x38, 0xc2, 0x27, 0xf2, 0xe9, 0xdd, 0xa3, 0x0c, 0xd6, 0x36, 0x99, 0x23, 0x25,
            0x78, 0x48, 0x0a, 0x40,
        ],
    ),
    (
        "master private key",
        &[
            0xfe, 0x74, 0x3f, 0xd5, 0xf2, 0x03, 0xaf, 0x53, 0xcc, 0xd9, 0x56, 0x8d, 0xf2, 0x7f,
            0x6d, 0x09, 0xd7, 0xf7, 0x56, 0xa2, 0x1a, 0xe9, 0xcd, 0x61, 0x35, 0x50, 0x68, 0x44,
            0xa9, 0x0f, 0x45, 0xcf,
        ],
    ),
    (
        "account key 44'",
        &[
            0xcc, 0x23, 0xd3, 0xc0, 0x82, 0xe2, 0x5e, 0x29, 0xad, 0xeb, 0xae, 0xf1, 0x72, 0x72,
            0xb0, 0xcc, 0x60, 0xd2, 0x3f, 0x9f, 0xc8, 0xd3, 0x62, 0x34, 0xe2, 0x31, 0xa9, 0x69,
            0x53, 0x66, 0x69, 0xca,
        ],
    ),
    (
        "account key 45'",
        &[
            0xdf, 0x40, 0x3f, 0x52, 0xff, 0xa1, 0x41, 0xfb, 0xff, 0x91, 0x4b, 0x4c, 0x3c, 0x92,
            0x0e, 0x14, 0x9b, 0x7c, 0x8f, 0xb4, 0xd8, 0x87, 0xc6, 0x92, 0x6b, 0x1c, 0x1e, 0x97,
            0xeb, 0x10, 0x61, 0x53,
        ],
    ),
    (
        "account key 22'",
        &[
            0xb6, 0x92, 0x70, 0xaa, 0x9e, 0x4c, 0xa5, 0x5e, 0x99, 0x95, 0xb6, 0x77, 0x56, 0x03,
            0xb9, 0x78, 0xf8, 0x71, 0x14, 0x3f, 0x96, 0xab, 0x1d, 0x94, 0xb4, 0x7e, 0x14, 0x14,
            0xf7, 0x2f, 0x2d, 0xd8,
        ],
    ),
    (
        "account chain code 44'",
        &[
            0x09, 0xdc, 0x49, 0x8a, 0x5a, 0x0a, 0x17, 0xe8, 0x04, 0xb5, 0x28, 0x04, 0x21, 0x64,
            0x35, 0x20, 0x94, 0x53, 0xc8, 0x81, 0x65, 0xa4, 0xf3, 0x39, 0x99, 0x7a, 0x29, 0xee,
            0xd0, 0xe3, 0x85, 0x92,
        ],
    ),
    (
        "receive chain public key",
        &[
            0xde, 0x6e, 0x66, 0x01, 0x9f, 0x36, 0x26, 0xd0, 0x97, 0x33, 0xd6, 0x46, 0xd0, 0xfe,
            0xdb, 0x0a, 0x8f, 0xfd, 0x51, 0x53, 0x6a, 0x01, 0x5b, 0x53, 0xc7, 0xcd, 0xb9, 0x2e,
            0x19, 0xf9, 0x4a, 0xf4,
        ],
    ),
    (
        "receive chain chain code",
        &[
            0x46, 0x56, 0x15, 0x44, 0x73, 0x5e, 0x23, 0x4b, 0x84, 0x5c, 0xea, 0x72, 0xd7, 0x53,
            0xf6, 0xa0, 0x2d, 0xe3, 0xdf, 0xb8, 0x89, 0x46, 0xdd, 0x71, 0x68, 0x64, 0x17, 0x22,
            0x1c, 0xe5, 0x6b, 0x10,
        ],
    ),
    (
        "receive address 0 public key",
        &[
            0x14, 0xff, 0xae, 0x6d, 0xfb, 0x2d, 0x5a, 0xa0, 0x0c, 0x45, 0x97, 0x1a, 0x60, 0x80,
            0x5d, 0xfe, 0x66, 0xeb, 0xc9, 0x8c, 0x14, 0xc1, 0xd8, 0xbd, 0x98, 0x50, 0x67, 0xb5,
            0x8d, 0x8d, 0x7c, 0xb7,
        ],
    ),
    (
        "receive address 20 public key",
        &[
            0xd9, 0x95, 0x58, 0xd9, 0xc4, 0x55, 0x10, 0x3b, 0x16, 0x05, 0x70, 0x6a, 0xe8, 0x80,
            0x56, 0x31, 0x92, 0x70, 0x39, 0x5e, 0x89, 0x60, 0x83, 0x35, 0xd5, 0xe7, 0x64, 0x31,
            0xcf, 0xfd, 0xcb, 0x99,
        ],
    ),
];

/// A buffer that must hold only zeros, by the bytes that do not.
struct Zeros(usize);

impl core::fmt::Display for Zeros {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self.0 {
            0 => f.write_str("only zeros"),
            set => write!(f, "{set} bytes NOT zero"),
        }
    }
}

/// When to sweep, from what the loop sees of the flow.
pub(super) struct Probe {
    /// Seeds held at the last pass.
    seeds: usize,
    /// When the control sweep is due.
    loaded_at: Option<u64>,
    /// A full wipe ran: sweep at the next pass.
    wiped: bool,
    /// When the camera was last seen on.
    camera_us: Option<u64>,
}

impl Probe {
    pub(super) const fn new() -> Self {
        Self {
            seeds: 0,
            loaded_at: None,
            wiped: false,
            camera_us: None,
        }
    }

    /// A full wipe ran and a new flow is about to stand.
    pub(super) fn wiped(&mut self) {
        self.wiped = true;
        self.seeds = 0;
        self.loaded_at = None;
    }

    /// Once a pass, after the loop's own scrub. `camera_on` says the
    /// decoder is fed frames.
    pub(super) fn pass<const N: usize>(
        &mut self,
        flow: &Flow<'_, N>,
        camera_on: bool,
        now_us: &mut dyn FnMut() -> u64,
        feed: &mut dyn FnMut(),
    ) {
        let now = now_us();
        if camera_on {
            self.camera_us = Some(now);
        }
        // Whether the decoder may still be at work on core 1.
        let busy = camera_on
            || self
                .camera_us
                .is_some_and(|at| now.saturating_sub(at) < QUIET_US);
        if core::mem::take(&mut self.wiped) {
            let start = now_us();
            #[cfg(feature = "p4")]
            sweep_memory("after a wipe", false, busy, feed);
            sweep("after a wipe", flow, busy, start, now_us, feed);
        }
        let seeds = flow.seed_count();
        // Any seed more, not only the first: the control waits for the last.
        if seeds > self.seeds {
            self.loaded_at = Some(now + LOADED_US);
            out!("wipeprobe: a seed was loaded, the control sweep runs in 60 s");
        }
        if self.seeds > 0 && seeds == 0 {
            self.loaded_at = None;
            let start = now_us();
            #[cfg(feature = "p4")]
            sweep_memory("after the last seed was deleted", false, busy, feed);
            sweep(
                "after the last seed was deleted",
                flow,
                busy,
                start,
                now_us,
                feed,
            );
        }
        self.seeds = seeds;
        if self.loaded_at.is_some_and(|at| now >= at) {
            self.loaded_at = None;
            let start = now_us();
            #[cfg(feature = "p4")]
            sweep_memory("with what is held (control)", true, busy, feed);
            sweep(
                "with what is held (control)",
                flow,
                busy,
                start,
                now_us,
                feed,
            );
        }
    }
}

/// How many times `needle` is on the main stack and where first, and on
/// core 1's stack unless `skip_core1`.
fn on_stacks(needle: &[u8], skip_core1: bool) -> (u32, usize, Option<u32>) {
    let (bottom, top) = stack::core0();
    let mut first = 0usize;
    let main = stack::find(bottom, top, needle, |at| {
        if first == 0 {
            first = at;
        }
    })
    .unwrap_or(0);
    let other = if skip_core1 {
        None
    } else {
        Some(
            stack::core1()
                .and_then(|(bottom, top)| stack::find(bottom, top, needle, |_| {}))
                .unwrap_or(0),
        )
    };
    (main, first, other)
}

/// The P4: search both stacks for every value in memory itself, past the
/// data cache, and say what was found and what the decoder's two buffers
/// hold there. Before [`sweep`], whose reads push lines out of the cache. A
/// `control` writes the cache back first; no other sweep does.
#[cfg(feature = "p4")]
fn sweep_memory(label: &str, control: bool, busy: bool, feed: &mut dyn FnMut()) {
    out!("wipeprobe: {label}, in memory:");
    if control && !stack::write_back() {
        out!("wipeprobe: the cache was NOT written back");
    }
    let expected = if control {
        "expected as on the stacks below"
    } else {
        "none expected"
    };
    for set in [&PLAIN, &PASSPHRASE] {
        let mut found = search_memory(set.values, busy, feed);
        found += search_memory(&[("fingerprint", &set.fingerprint)], busy, feed);
        out!(
            "wipeprobe: {label}, in memory, {}: {found} of {} found on the stacks, {expected}",
            set.name,
            set.values.len() + 1
        );
    }
    let found = search_memory(FORMS, busy, feed);
    out!(
        "wipeprobe: {label}, in memory, other forms: {found} of {} found on the stacks, none expected",
        FORMS.len()
    );
    feed();
    let held = if busy {
        None
    } else {
        decode_core::probe_held_in_memory()
    };
    match held {
        Some((code, picture)) => out!(
            "wipeprobe:  the decoder, in memory: the last code's bytes, {}; its picture, {}",
            Zeros(code),
            Zeros(picture)
        ),
        None => out!("wipeprobe:  the decoder, in memory: not judged, core 1 may be working"),
    }
}

/// Search the stacks for each of `values` past the data cache, a line each,
/// and return how many were found. Core 1's is left alone while `busy`.
#[cfg(feature = "p4")]
fn search_memory(values: &[(&str, &[u8])], busy: bool, feed: &mut dyn FnMut()) -> usize {
    let mut found = 0;
    for (name, needle) in values {
        feed();
        let count = |(bottom, top)| stack::find_in_memory(bottom, top, needle, |_| {}).unwrap_or(0);
        let main = count(stack::core0());
        let other = (!busy).then(|| stack::core1().map_or(0, count));
        if main > 0 || other.unwrap_or(0) > 0 {
            found += 1;
        }
        let other = Core1(other);
        out!("wipeprobe:   {name}, in memory: main stack {main}, core 1 stack {other}");
    }
    found
}

/// Search for every value and say what was found. `busy`: the decoder may
/// be at work, so core 1's stack is left alone. `start`: when the sweep
/// began, the P4's search of memory itself with it.
fn sweep<const N: usize>(
    label: &str,
    flow: &Flow<'_, N>,
    busy: bool,
    start: u64,
    now_us: &mut dyn FnMut() -> u64,
    feed: &mut dyn FnMut(),
) {
    out!("wipeprobe: {label}");
    if busy {
        out!("wipeprobe:   the camera is on or just off: core 1's stack is not swept");
    }
    for set in [&PLAIN, &PASSPHRASE] {
        out!("wipeprobe:  {}:", set.name);
        let mut found = search(set.values, flow, busy, feed);
        feed();
        let (main, first, other) = on_stacks(&set.fingerprint, busy);
        if main > 0 || other.unwrap_or(0) > 0 {
            found += 1;
        }
        let other = Core1(other);
        out!(
            "wipeprobe:   fingerprint (stacks only): main stack {main}, core 1 stack {other}, first at {first:#x}"
        );
        out!(
            "wipeprobe: {label}, {}: {found} of {} found, {} expected",
            set.name,
            set.values.len() + 1,
            set.expected(flow)
        );
    }
    out!("wipeprobe:  the words in other forms:");
    let found = search(FORMS, flow, busy, feed);
    out!(
        "wipeprobe: {label}, other forms: {found} of {} found, none expected",
        FORMS.len()
    );
    feed();
    let held = if busy {
        None
    } else {
        decode_core::probe_held()
    };
    match held {
        Some((code, picture)) => out!(
            "wipeprobe:  the decoder's memory: the last code's bytes, {}; its picture, {}",
            Zeros(code),
            Zeros(picture)
        ),
        None => out!("wipeprobe:  the decoder's memory: not judged, core 1 may be working"),
    }
    out!(
        "wipeprobe: {label}: swept in {} ms",
        now_us().saturating_sub(start) / 1000
    );
}

/// Search for each of `values` everywhere, a line each, and return how many
/// were found.
fn search<const N: usize>(
    values: &[(&str, &[u8])],
    flow: &Flow<'_, N>,
    busy: bool,
    feed: &mut dyn FnMut(),
) -> usize {
    let mut found = 0;
    for (name, needle) in values {
        feed();
        let (main, first, other) = on_stacks(needle, busy);
        feed();
        let lent = flow.probe_buffers(needle);
        feed();
        let scan = stack::find_in_cleared(needle, |_| {});
        if main > 0 || other.unwrap_or(0) > 0 || lent > 0 || scan > 0 {
            found += 1;
        }
        let other = Core1(other);
        out!(
            "wipeprobe:   {name}: main stack {main}, core 1 stack {other}, lent buffers {lent}, scan buffers {scan}, first at {first:#x}"
        );
    }
    found
}
