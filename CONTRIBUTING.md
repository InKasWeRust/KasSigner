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

# Contributing to KasSigner

Thank you for your interest in KasSigner. It signs real funds, so every change
is held to one standard: it must be right, and it must be easy to check.

## Security vulnerabilities

**Do not open a public issue for a security vulnerability.** Email
kassigner@proton.me with the subject `[SECURITY]`. See
[SECURITY.md](SECURITY.md) for the full policy.

## What we need help with

Most of it needs no code.

- **Security review**, first of `crates/kassigner-crypto`,
  `crates/kassigner-kaspa`, `crates/kassigner-protocol` and
  `firmware/kassigner-fw`.
- **Testing on your own unit**: the boot screen and its self-tests, making and
  restoring seeds, scanning, signing, backups. A report from a unit we do not
  hold is worth a lot.
- **QR scanning** with each board's camera, in real light, from real screens.
- **New boards**, each one a crate of its own behind `kassigner-hal`'s traits.
- **Wallets integrating the SDK**, and word of what is missing or unclear in
  it.
- **Documentation.**

## Reporting a bug

Open an issue with:

- the board, and the version and `Hash:` line its boot screen shows;
- what you did, step by step;
- what you expected, and what happened instead;
- the console log, if you can; a `diag` build adds what the unit was doing
  ([On a unit](#on-a-unit)). Use a test seed for it: a `diag` log prints
  kpubs, fingerprints and every review page.

**Never post your words, a SeedQR, a backup, or a photo of a screen showing a
secret.**

## Before you start

For anything bigger than a fix, open an issue first, so we agree on the
approach before you spend days on it.

Some things will not be merged, however well they are done:

- coins other than Kaspa;
- anything that turns on a radio, or moves data over a cable;
- anything written to the unit's flash;
- Kaspa rules of our own: rusty-kaspa decides;
- telemetry, accounts, or anything that reports home.

## How to contribute

1. Fork the repository, and set up once ([Set up](#set-up)).
2. Create a branch: `git checkout -b feature/my-feature`.
3. Make your change, with the tests that pin it.
4. From the repository root, run the host chain. It must pass whole:

   ```sh
   cargo fmt --all -- --check && cargo +esp195 test-all && cargo +esp195 clippy-all && cargo deny check
   cargo +esp195 test --locked --release -p kassigner-fw --test flow
   ```

   The second line runs the flow tests optimised, as CI does: the memory
   tests run only there.

5. If you touched one of these, check it as CI does:

   | You touched | Run |
   | --- | --- |
   | The SDK packages, or a dependency | `sh crates/kassigner-sdk-wasm/build.sh`, `sh crates/kassigner-sdk-wasm/build.sh watch`, `cargo +esp195 test --locked -p kassigner-sdk-wasm --no-default-features`, `sh crates/kassigner-sdk-ffi/build.sh` and `sh release/notices.sh --check` |
   | Code that reads data from outside: a QR, a request, a card, a photo, a node's answer | `cargo +esp195 fuzz-all` |
   | A shell script, or a workflow | `shellcheck` on the scripts, and `actionlint` |
   | `vendor/rqrr` | `cargo test` and `cargo clippy --all-targets -- -D warnings`, from that folder |

   Each script lists what it needs at its top.

6. If you touched `firmware/` or a crate it depends on, flash every board you
   have ([On a unit](#on-a-unit)). Every self-test must pass at boot.
7. If your change alters a generated file, make it again with its command
   ([Auto-generated files](#auto-generated-files)), never by hand.
8. Commit with clear messages. One change per pull request.
9. Open the pull request. Its template asks what you verified, and what you
   did not.

## Code standards

- Every crate the unit runs is `no_std`. Prefer stack buffers with bounds
  known at compile time.
- All code, comments and strings in English.
- Every source file carries its crate's licence header: MPL-2.0 in the SDK and
  the crates it is built from, GPL-3.0-or-later in `kassigner-crypto`,
  `kassigner-fat32` and everything under `firmware/`. Copy it from a file
  beside yours. A GPL crate may depend on an MPL one, never the other way
  round.
- Each crate sits at a level, listed in the root `Cargo.toml`, and depends only
  on its own level and those below: 0 someone else's specification, 1 this
  project's design, 2 key material, 3 the boards, the flow and the SDK, 4 the
  program. Making, deriving and signing with private keys is level 2. The SDK
  never reaches level 2, and `crates/kassigner-sdk/tests/no_keys.rs` checks it.
- `kassigner-kaspa` follows rusty-kaspa 2.3.0 and is tested against it. Where
  the two disagree, rusty-kaspa is right.
- `unsafe` lives only in `kassigner-hal-esp32s3` and `kassigner-hal-esp32p4`,
  as little as possible, each block with a `// SAFETY:` comment saying why it
  is sound. Every other crate of ours a unit runs forbids it, the vendored QR
  decoder included; the two SDK binding crates deny it, as their binding
  macros generate it. When the flow needs
  what only `unsafe` gives, `kassigner-hal` defines a safe trait, each board
  implements it, and the logic lives once in `kassigner-fw`.
- A type that holds a secret wipes itself when dropped. A secret leaves the
  unit sealed, or in the clear to the person: a seed's words or a private key,
  as text or as a code on the screen. It never goes in the clear to the
  console, and to a card only as a seed backup its owner chose to save with no
  password, past the warning.
- No network-capable dependencies in the firmware.
- A new board is a new crate under `firmware/`. No code in `kassigner-fw`
  depends on which board it runs on. A message may name one.
- Zero warnings: clippy runs with `-D warnings`.

## Building and testing

### Set up

Rust 1.95 for the host, and the esp-rs toolchain of the same release, named
`esp195`, for the units:

```sh
rustup toolchain install 1.95.0
cargo install espup cargo-deny --locked
cargo install espflash --version 4.6.0 --locked
espup install --name esp195 --toolchain-version 1.95.0.0
. ~/export-esp.sh
```

Source `~/export-esp.sh` in every new terminal before building for a unit.
Then, once after every clone, from the repository root:

```sh
sh firmware/kassigner-hal-esp32p4/esp-hal-fork/fork.sh
```

It makes the esp-hal fork, from crates.io sources checked against the index.
Five of its fixes switch on only in the P4 revision 1.3 build. The sixth,
limits in time on the SD card's waits and on the start of a DMA transfer, is
in both P4 builds. The S3 builds get esp-hal as published. Until it has run,
no cargo command in the workspace resolves.

Whenever esp-hal changes, compare the fuse positions the P4 takes from it
(`firmware/kassigner-hal-esp32p4/src/efuse.rs`) with Espressif's two tables,
`esp_efuse_table.csv` and `esp_efuse_table_v3.0.csv` in ESP-IDF's
`components/efuse/esp32p4/`: no test notices a wrong one.

For the SDK packages, also the browser target on the same Rust and the two
tools their build checks at exact versions:

```sh
rustup target add wasm32-unknown-unknown --toolchain 1.95.0
cargo install wasm-bindgen-cli --version 0.2.126 --locked
```

and Binaryen's `wasm-opt` 133 (`brew install binaryen`, or Binaryen's own
release).

### On the host

The host chain is step 4 above. `test-all` and `clippy-all` add the S3 board
features, so its host tests run too. No board is needed, and the stock
`+1.95.0` toolchain works as well as `+esp195`.

### On a unit

From `firmware/kassigner-signer`, with the unit on USB:

| Unit | Build, flash and open the console | With bench logging |
| --- | --- | --- |
| M5Stack CoreS3 | `cargo +esp195 m5` | `cargo +esp195 m5-diag` |
| Waveshare ESP32-S3-Touch-LCD-2, autofocus camera | `cargo +esp195 ws-af` | `cargo +esp195 ws-af-diag` |
| Waveshare ESP32-S3-Touch-LCD-2, fixed-focus camera | `cargo +esp195 ws-ff` | `cargo +esp195 ws-ff-diag` |
| Waveshare ESP32-P4-WIFI6-Touch-LCD-3.5, chip revision 1.3 | `cargo +esp195 p4` | `cargo +esp195 p4-diag` |
| Waveshare ESP32-P4-WIFI6-Touch-LCD-3.5, chip revision 3.2 | `cargo +esp195 p4v3` | `cargo +esp195 p4v3-diag` |

The revision 3.2 lines build into their own folder, `target/p4v3`, so the two
P4 builds do not rebuild each other.

The hardware tests: `cargo +esp195 m5-hwtest` or `cargo +esp195 ws-hwtest` from
`firmware/kassigner-hal-esp32s3`, and `cargo +esp195 p4-hwtest` (revision 1.3)
or `cargo +esp195 p4v3-hwtest` (revision 3.2) from
`firmware/kassigner-hal-esp32p4`.

The probes are bench builds, never shipped. Each is run as `cargo +esp195
<line>` from the folder named, and is explained by the notes at the top of
its file: what it runs and how to read what it prints. Not every probe has a
line for every unit. A line ending in `-build` only builds: its image is
signed with a locked unit's key and written as an update
([docs/LOCKING.md](docs/LOCKING.md)).

From `firmware/kassigner-signer`:

| Probe | What it is for | Lines | Explained in |
| --- | --- | --- | --- |
| Wipe | The firmware searching its own memory for the values of a published test seed, with and without a passphrase: with it held, after it is deleted, after a wipe | `m5-wipeprobe`, `ws-af-wipeprobe`, `ws-ff-wipeprobe`; the same three ending in `-build`, `p4-wipeprobe-build`, `p4v3-wipeprobe-build` | `src/device/wipeprobe.rs` |
| Seed | A fixed seed stored, derived from and scrubbed, then the stack and PSRAM searched for what is left | `m5-seedprobe`, `ws-seedprobe`, `p4-seedprobe` | `examples/seed_probe.rs` |
| Panic | A marker planted, a panic on either core, then what the panic left | `m5-panicprobe`, `ws-panicprobe`, `p4-panicprobe`; the same three ending in `1` for core 1 | `examples/panic_probe.rs` |
| Watchdog | The loop stops feeding the watchdog, which resets the chip | `m5-wdtprobe`, `ws-wdtprobe`, `p4-wdtprobe`, `p4v3-wdtprobe` | `Cargo.toml`, the `wdtprobe` feature |
| Stack | How deep the two stacks go, with no scrub running | `m5-stackprobe`, `ws-stackprobe` | `Cargo.toml`, the `stackprobe` feature |
| Touch capture | Every read of a finger on the seed screen, written out raw | `m5-touchcap`, `ws-touchcap`, `p4-touchcap`, `p4-touchcap-build`, `p4v3-touchcap-build` | `src/device/touchcap.rs` |
| UI | The brand screens drawn a band at a time, with timings and memory | `m5-ui`, `ws-ui`, `p4-ui` | `examples/ui_probe.rs` |
| Decode | The same QR frames decoded the same way on each unit | `m5-decode`, `ws-decode`, `p4-decode` | `examples/decode_probe.rs` |
| Search | What one address costs to derive, with and without the curve's tables | `m5-search`, `ws-search`, `p4-search`; the same three ending in `-tables` | `examples/search_probe.rs` |

From the two board crates, besides the hardware tests:

| Probe | What it is for | Lines | Explained in |
| --- | --- | --- | --- |
| Captures, S3 units | Raw samples of the camera, the chip's generator, touch and the IMU, and QR frames | `m5-capture-cam`, `-rng`, `-touch`, `-imu`, `-qr`, `-qr-read`; the same six starting `ws-` | `firmware/kassigner-hal-esp32s3/examples/m5_capture.rs`, `waveshare_capture.rs` |
| Unit, P4 | The layer the flow talks to: bring-up, viewfinder, decoder, touch | `p4-unit`, `p4v3-unit` | `firmware/kassigner-hal-esp32p4/examples/p4_unit.rs` |
| Entropy, P4 | The chip's generator, raw | `p4-entropy`, `p4v3-entropy` | `firmware/kassigner-hal-esp32p4/examples/p4_entropy.rs` |
| Capture, P4 | Raw camera or touch samples, for a locked unit | `p4-capture-build`, `p4v3-capture-build` | `firmware/kassigner-hal-esp32p4/examples/p4_capture.rs` |

The wipe probe is loaded with two seeds only, the published test words its
notes give, with no passphrase and with the one they name. Never load another
on it: its console stays open on a locked unit too. The stack probe likewise
takes the abandon test seeds only. Of the Waveshare lines, only the wipe
probe's name the camera module; the other `ws-` lines build for the autofocus
one.

### Auto-generated files

| Files | Make them again with |
| --- | --- |
| `crates/kassigner-kaspa/src/kat_sighash.rs` | `KAT_REGENERATE=1 cargo +esp195 test -p kassigner-kaspa --test upstream boot_sighash` |
| `firmware/kassigner-fw/src/ui/gen/` | `UI_REGENERATE=1 cargo +esp195 test -p kassigner-fw --test ui_assets` |
| `spec/vectors/v110/sdk/` | `KASSIGNER_SDK_VECTORS=write cargo +esp195 test -p kassigner-fw --test sdk` |
| `spec/vectors/v110/node/` | `KASSIGNER_NODE_VECTORS=write cargo +esp195 test -p kassigner-kaspa -p kassigner-sdk-host` |
| `THIRD_PARTY_NOTICES` of the SDK packages and the firmware | `sh release/notices.sh` |

Vectors copied from elsewhere, such as `spec/vectors/v110/covenants/`, stay
byte for byte as their source has them.

## Licence

By contributing, you agree that your contribution is licensed under the
licence of the crate it lands in.
