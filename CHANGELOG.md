<!--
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
-->

# Changelog

Every notable change to KasSigner is recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/).

The history of v1.0.0 to v1.0.7 is on the
[`v1.0.x` branch](https://github.com/InKasWeRust/KasSigner/blob/v1.0.x/CHANGELOG.md).

## [1.1.2]: 2026-12-02

### Changed

- **A multisig group of one key pays its key**, as rusty-kaspa's wallet makes
  the address: a `kaspa:q…` address at the group's `45'` places. v1.0.6 to
  v1.1.1 gave it the address of a 1-of-1 script (`kaspa:p…`), which no other
  wallet finds. Coins at those old addresses are still signed, and the SDK
  and the test tool still find and spend them. Groups of two keys or more are
  unchanged.

- **The Waveshare S3 firmware comes for each of its two camera modules**:
  `waveshare-ff` for the fixed-focus module and `waveshare-af` for the
  autofocus one, which is mounted rotated. v1.1.0 and v1.1.1 had one
  `waveshare` file, made for the autofocus module: a unit with the
  fixed-focus module showed its camera picture upside down and mirrored,
  and still read QR codes. The `waveshare` files are gone; `waveshare-af`
  is what they were. A build with `--features waveshare` alone is refused.

- **New Seed asks for a passphrase**, as Dice Seed and a loaded seed do:
  after the words and BACKUP CHECK, typed twice, or OK on an empty line for
  none. v1.1.0 and v1.1.1 stored a new seed with no passphrase. A BIP85
  child is still stored with none. A passphrase is not a backup: the seed is
  marked as backed up by its words only.

Also: the multisig group rules are checked against vectors made by
rusty-kaspa 2.1.0's own wallet.

## [1.1.1]: 2026-11-24

### Changed

- **A transaction with no outputs is refused** before review: it would give all
  it spends to the fee. The SDK's `prepare` refuses it too.
- **A seed backup with no password** is offered only for a seed opened with a
  passphrase, past a warning.
- **New Seed asks 12 or 24 words** before its capture. Twenty-four keep all
  256 bits gathered; twelve keep half, as before.

Also: the password meter's words, a count beside typed lines, the No
Descriptor warning on more screens, stricter checks on the seed's sources, the
SDK's 1 MiB limit on bundles, and releases built only from a commit CI passed.

### Fixed

- **A passphrase longer than 64 characters** stopped there without a word,
  opening another wallet.
- **A KSPT reply** is checked whole against the transaction reviewed, and a
  signature with a hash type other than ALL is refused.
- **One key in a PSKB written under both parities** counted as two signers.

Also: a message the screen did not draw, the M5's camera, the P4's panel and
camera, SD cards, a multisig path hint, and the SDK's QR picture.

## [1.1.0]: 2026-11-16

A fresh start. Every line is new: KasSigner is rebuilt as fifteen Rust crates
in one workspace, runs on a third board, and comes with an SDK that any Kaspa
wallet can use.

### Added

- **A third unit, the Waveshare ESP32-P4-WIFI6-Touch-LCD-3.5.** Its Wi-Fi chip,
  an ESP32-C6, is held powered down from boot and can be removed from the
  board. The firmware runs on chip revision 1.3 only: a board with a v3.x
  chip is not supported.
- **The SDK.** `kassigner-sdk` and `kassigner-sdk-host` for Rust,
  `kassigner-sdk-wasm` for JavaScript and TypeScript, `kassigner-sdk-ffi` for
  Swift, Kotlin and Python. It imports what a unit hands over, builds requests,
  reads the signed replies and finishes the transaction. It holds no seed and
  cannot reach the key crate. Each release carries its browser package and
  bindings, under the same signature as the firmware.
- **PSKB**, rusty-kaspa's standard bundle, read and answered beside KSPT. The
  unit replies in the format it was given.
- **Secure Boot with your own key.** The release carries the S3's and the P4's
  Secure Boot bootloaders unsigned, for each owner to sign. The boot screen
  judges the fuses: Verified OK, Not provisioned, or NOT SECURE with every open
  hole named.
- **The image hash on screen.** At every boot the unit hashes its own firmware
  and shows it, to compare with the release's `SHA256SUMS`, signed with Sign
  Message by `kassigner.kas`.
- **A reproducible build** of every release file in one pinned Docker image
  ([REPRODUCIBLE.md](REPRODUCIBLE.md)).
- **Boot self-tests.** Each crate carries known answers that the unit checks at
  every boot and the tests check on any host. Kaspa's sighash table among them
  is generated from rusty-kaspa 2.1.0.
- **Argon2id** (16 MiB, 4 passes) for SD backups made on the P4. Such a backup
  opens only on a P4; one made on an S3 opens on every unit.
- **KCC-3 addresses** at `m/22'/111111'/0'`, a proposal not yet adopted.
- **Time-Locked Savings** covenant cards, written in SilverScript, signed and
  checked on the unit. The card's source is in the repository, and a test
  compiles it and compares the result with the program the unit holds.
- **The User Manual**, a PDF with every release.

### Changed

- **One firmware per board, for every unit.** The same build runs on a blank
  unit, and, signed with its owner's key, on a provisioned one.
- **Refused on arrival.** A request the unit cannot show or sign in full, one
  with an input the seed cannot sign, or a multisig that repeats a key, is
  refused when it is scanned, before any page is shown.
- **One way to make a seed.** Every entropy source the unit has must give its
  share. The chip's own generator is mixed in and counted as nothing.
- **The fingerprint** is the standard BIP32 one, so other wallets show the
  same eight characters.
- **Finding your own inputs.** Inputs further along the account are found by
  searching, up to 1,000 keys on each chain.
- **Multisig** follows the `45'` scheme only, with up to five keys.
- **A passphrase is typed twice**, as passwords are, so a key pressed by
  mistake is caught.
- **kassigner.org** is now the project's test tool. The copy hosted there
  cannot send; the full tool is in its own repository, for an owner to run.
- **Licence.** The firmware is GPL-3.0-or-later. The SDK and the crates it is
  built from are MPL-2.0, so any wallet can integrate them.

### Removed

- **The firmware's own signature check.** Secure Boot with the owner's key and
  the image hash on screen replace it.
- **Stealth payments**, reading included.
- **Saving a seed's xprv to the card.** The master and account keys are shown
  on screen only. xprv backups made by v1.0.7 still open.

### Coming from v1.0.7

- Your seed stays the same seed. Words, SeedQRs and SD backups from v1.0.7 open,
  xprv backups included, and so do photos made by v1.0.5 to v1.0.7 that hide
  up to 256 bytes.
- Covenant cards made with v1.0.7 were test cards and are no longer supported.
  Run the v1.0.7 site from the `v1.0.x` branch, load your kpub, and withdraw
  the funds or keep the cards' backups. The manuals are on that branch.
- Requests from a v1.0.7 companion are still read. A wallet built on v1.0.7
  gets its single-key answer in the form it reads: for such a request, SIGNED
  TX QR's Wallet card shows the reply as a v1.0.7 unit did, and says
  "KSPT v1.0.7". This stays until those wallets move to the SDK.
- The fingerprint shown for a seed changes. Its addresses do not.
- A multisig group needs every cosigner on v1.1.0. Groups built on `44'` keys,
  which ended in v1.0.5, are not recognised: move their funds with an earlier
  release first.

[1.1.2]: https://github.com/InKasWeRust/KasSigner/releases/tag/v1.1.2
[1.1.1]: https://github.com/InKasWeRust/KasSigner/releases/tag/v1.1.1
[1.1.0]: https://github.com/InKasWeRust/KasSigner/releases/tag/v1.1.0
