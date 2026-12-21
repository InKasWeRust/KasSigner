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
//! The values are those of one fixed seed, a published BIP39 test vector
//! (entropy `7f` thirty-two times, no passphrase), so anyone can load it:
//!
//! ```text
//! legal winner thank year wave sausage worth useful
//! legal winner thank year wave sausage worth useful
//! legal winner thank year wave sausage worth title
//! ```
//!
//! Its fingerprint is `0d9250da`. Everyone knows it: it must never hold
//! funds. **Load only that seed on a `wipeprobe` build**: any other is not
//! searched for, and the console stays open on a provisioned unit too.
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
//! - 60 seconds after a first seed is held, as the control: the values in
//!   use must be found then, or the probe proves nothing.
//! - When the last seed is deleted.
//! - After a full wipe, the logo's or the idle one, once the new flow stands.
//!
//! # What it sweeps
//!
//! The main stack whole, which holds the flow and everything its steps ran
//! in; core 1's stack, once the camera has been off for two seconds (with
//! it on, or just off, the decoder may still be writing or clearing there,
//! and a count would mean nothing: the line says "not swept"); the buffers
//! lent to the flow, the pump's keys among them; and the two scan buffers,
//! where a SeedQR's frames and payload pass. The fingerprint is four bytes,
//! which large buffers hold by chance: it is searched for in the stacks
//! only.
//!
//! On the S3 units the buffers in PSRAM are read through the cache, which
//! is what the firmware itself sees, not the memory chip read directly; the
//! P4's scan buffers are read past its cache.
//!
//! Not swept: the camera's frames, the decoder's image, the Argon2id work
//! area and heap nothing holds. And one blind spot no probe inside the unit
//! can close: the sweep runs on the stack it searches, so its own frames, a
//! few hundred bytes just under the loop's, write over whatever lay there.
//!
//! # What it prints
//!
//! A line per value with its counts and the first address on the main
//! stack, never the bytes, then how many of the values were found and how
//! long the sweep took: the loop stands still meanwhile, the watchdog fed
//! between values. With the seed held, 10 of the 12 are found: the BIP39
//! seed and the master key are not kept once the wallet is open.

use super::*;

/// After a first seed is held, how long until the control sweep: time for
/// the wallet to open and the pump to pass its first keys.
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

/// The seed's fingerprint, searched for in the stacks only.
const FINGERPRINT: [u8; 4] = [0x0d, 0x92, 0x50, 0xda];

/// The seed's values, by name: secrets first, then public ones.
const NEEDLES: &[(&str, &[u8])] = &[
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
            sweep("after a wipe", flow, busy, now_us, feed);
        }
        let seeds = flow.seed_count();
        if self.seeds == 0 && seeds > 0 {
            self.loaded_at = Some(now + LOADED_US);
            out!("wipeprobe: a seed is held, the control sweep runs in 60 s");
        }
        if self.seeds > 0 && seeds == 0 {
            self.loaded_at = None;
            sweep("after the last seed was deleted", flow, busy, now_us, feed);
        }
        self.seeds = seeds;
        if self.loaded_at.is_some_and(|at| now >= at) {
            self.loaded_at = None;
            sweep("with the seed held (control)", flow, busy, now_us, feed);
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

/// Search for every value and say what was found. `busy`: the decoder may
/// be at work, so core 1's stack is left alone.
fn sweep<const N: usize>(
    label: &str,
    flow: &Flow<'_, N>,
    busy: bool,
    now_us: &mut dyn FnMut() -> u64,
    feed: &mut dyn FnMut(),
) {
    let start = now_us();
    out!("wipeprobe: {label}");
    if busy {
        out!("wipeprobe:   the camera is on or just off: core 1's stack is not swept");
    }
    let mut found = 0;
    for (name, needle) in NEEDLES {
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
    feed();
    let (main, first, other) = on_stacks(&FINGERPRINT, busy);
    if main > 0 || other.unwrap_or(0) > 0 {
        found += 1;
    }
    let other = Core1(other);
    out!(
        "wipeprobe:   fingerprint (stacks only): main stack {main}, core 1 stack {other}, first at {first:#x}"
    );
    out!(
        "wipeprobe: {label}: {found} of {} found, in {} ms",
        NEEDLES.len() + 1,
        now_us().saturating_sub(start) / 1000
    );
}
