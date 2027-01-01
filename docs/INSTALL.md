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

# Installing KasSigner

From a board in its box to a signer you have checked yourself. No Rust and no
build are needed: you flash a release image, then check it on the unit's own
screen.

> [!WARNING]
> **Mainnet only.** There is no testnet mode.

## What you need

| Board | Chip | Its release image |
| --- | --- | --- |
| M5Stack CoreS3 | ESP32-S3 | `kassigner-<version>-m5stack-full.bin` |
| Waveshare ESP32-S3-Touch-LCD-2, fixed-focus camera | ESP32-S3 | `kassigner-<version>-waveshare-ff-full.bin` |
| Waveshare ESP32-S3-Touch-LCD-2, autofocus camera | ESP32-S3 | `kassigner-<version>-waveshare-af-full.bin` |
| Waveshare ESP32-P4-WIFI6-Touch-LCD-3.5, chip revision 1.3 | ESP32-P4, revision 1.3 | `kassigner-<version>-p4-full.bin` |
| Waveshare ESP32-P4-WIFI6-Touch-LCD-3.5, chip revision 3.2 | ESP32-P4, revision 3.2 | `kassigner-<version>-p4v3-full.bin` |

- **A camera on the Waveshare ESP32-S3 board.** It is sold with or without
  one, an OV5640 module on its camera connector. The other two boards always
  have theirs. The module comes in two kinds, fixed focus and autofocus, which
  sit opposite ways up on the board, so each has its own image: `waveshare-ff`
  and `waveshare-af`. The firmware cannot tell them apart; on the modules we
  have used, the autofocus one has `FD5640` printed on its ribbon and the
  fixed-focus one `5640` alone. Neither focuses by itself: the board does not
  power the autofocus lens, which is not driven without extra soldering.
  Releases 1.1.0 and 1.1.1 have one `waveshare` image, made for the autofocus
  module.
- **The P4's chip revision decides its image.** Two chip revisions are
  supported, and each needs its own image: `p4` for revision 1.3, `p4v3`
  for revision 3.2. Each checks the revision at boot and does not start on
  the other: with the wrong image the screen stays black, nothing is
  harmed, and flashing the right one starts the unit. Revisions 3.0 and 3.1
  are not supported: each image checks the chip's ROM at start and stops on
  any but its own, though no 3.0 or 3.1 has been tried. A revision 3.1 must
  never be locked ([LOCKING.md](LOCKING.md) says why). Releases up to 1.1.2
  have the revision 1.3 image only. To read the revision before flashing,
  plug the board in and run:

  ```sh
  espflash board-info --no-stub
  ```

  It writes nothing. The line `Chip type:` ends with the revision, for
  example `esp32p4 (revision v3.2)`. The chip's printed marking says it
  too: in its manufacturing code, the letter after the first one is `E` on
  revision 1.3, `G` on 3.1, and `H` or `J` on 3.2.
- **A microSD card**, for backups and for moving files to and from your
  wallet.
- **A USB data cable** and a computer, for flashing only.
- **espflash 4.6.0**, the version the release is built with: from its
  [release page](https://github.com/esp-rs/espflash/releases/tag/v4.6.0), or
  with Rust installed:

  ```sh
  cargo install espflash --version 4.6.0 --locked
  ```

## 1. Download the release and check it

From the [release page](https://github.com/InKasWeRust/KasSigner/releases),
take your board's `-full.bin`, `SHA256SUMS` and the signed message,
`KasSg<digits>.txt`: the digits are the version's without its dots, so
`KasSg114.txt` for 1.1.4. Then four checks, each proving one thing:

| Check | Proves |
| --- | --- |
| The signed message is valid, and its address is the release address | The line came from the project |
| The SHA-256 of `SHA256SUMS` is the hash in that line | The list is the one that was signed |
| Each file you downloaded matches its line in `SHA256SUMS` | The files are the ones in the list |
| After flashing, the hash on the unit's screen matches the list | Your flash took. The firmware reports its own hash, so this holds for a unit you flashed yourself |

### The signed message

`KasSg<digits>.txt` is one line of text, signed with Kaspa's standard
message signature by a KasSigner unit:

```text
-----BEGIN KASPA SIGNED MESSAGE-----
KasSigner v<version> SHA256SUMS <the SHA-256 of SHA256SUMS>
-----BEGIN SIGNATURE-----
<the release address>
<the signature, 128 hex characters>
-----END KASPA SIGNED MESSAGE-----
```

Check it with any of these; each says which address signed:

- **[kassigner.org](https://kassigner.org)**: its "Check a message" page.
- **A KasSigner unit**: copy the file to the card, then Tools, Sign Message,
  "Load .TXT from SD", and CHECK. It answers **VALID SIGNATURE** and
  "Signed by:" with the address. No seed is needed.
- **rusty-kaspa's command-line wallet**: `message verify <address>
  <signature>`, then the line of text when it asks for the message.

A valid signature only says which address signed. **Compare that address with
the release address, taken from somewhere other than the release:**

```text
kaspa:qqz0xdq9tu92hgraa89rcmae23f8h09zzzsy4f4agvasmsw3958cza0mv7x86
```

It is published in three places: on kassigner.org, on the project's X
account, [@KasSigner](https://x.com/KasSigner), and as the Kaspa Name Service
record of `kassigner.kas`. It never changes. The address is what counts; the
name only points at it.

### The list and the files

The hash of the list, to compare with the one in the signed line:

```sh
sha256sum SHA256SUMS
```

Every downloaded file against the list:

```sh
sha256sum --ignore-missing -c SHA256SUMS
```

It skips files that are not there, so look for your image's own name with
`OK` beside it.

On macOS the same two are `shasum -a 256 SHA256SUMS` and
`shasum -a 256 --ignore-missing -c SHA256SUMS`. On Windows,
`certutil -hashfile <file> SHA256` prints one file's hash to compare by eye.

## 2. Flash the unit

Plug the board in and write the full image at `0x0`. It holds the bootloader,
the partition table and the firmware.

M5Stack CoreS3:

```sh
espflash write-bin 0x0 kassigner-<version>-m5stack-full.bin
```

Waveshare ESP32-S3-Touch-LCD-2 with the fixed-focus camera:

```sh
espflash write-bin 0x0 kassigner-<version>-waveshare-ff-full.bin
```

Waveshare ESP32-S3-Touch-LCD-2 with the autofocus camera:

```sh
espflash write-bin 0x0 kassigner-<version>-waveshare-af-full.bin
```

If the camera picture on the Waveshare ESP32-S3 then shows upside down and
mirrored, the unit carries the other module: write the other image the same
way. QR codes are read either way.

Waveshare ESP32-P4-WIFI6-Touch-LCD-3.5, chip revision 1.3, which needs
`--no-stub`:

```sh
espflash write-bin --no-stub 0x0 kassigner-<version>-p4-full.bin
```

Waveshare ESP32-P4-WIFI6-Touch-LCD-3.5, chip revision 3.2:

```sh
espflash write-bin 0x0 kassigner-<version>-p4v3-full.bin
```

With several serial devices connected, add `--port` and the board's port:

```sh
espflash write-bin --port <port> 0x0 kassigner-<version>-m5stack-full.bin
```

To find the port, list them with the board unplugged and again with it
plugged in; the one that appears is the board's. espflash lists them the same
way on every system:

```sh
espflash list-ports --list-all-ports
```

On macOS a board appears twice: take the name that begins with `/dev/cu.`.

Or with the system's own command:

| System | Command | A port looks like |
| --- | --- | --- |
| macOS | `ls /dev/cu.*` | `/dev/cu.usbmodem101` |
| Linux | `ls /dev/ttyACM* /dev/ttyUSB*` | `/dev/ttyACM0` |
| Windows, in PowerShell | `[System.IO.Ports.SerialPort]::GetPortNames()` | `COM3` |

If espflash cannot connect, put the board in download mode first: switch it
off and unplug it, hold its BOOT button, plug it in, release. Unplugging alone
does not switch off the M5 or the P4, which have batteries. On the P4, BOOT
is the inner one of its three buttons in a row; the table in
[LOCKING.md](LOCKING.md) step 7 shows where it is on each board.

## 3. First boot: check what the unit runs

When the write ends the unit restarts; if it does not, press its reset button
once, briefly. At every boot it runs its self-tests and shows its verification
screen for three seconds:

| Line | A new unit shows |
| --- | --- |
| `Version:` | The release's version |
| `Hash:` | The first 8 and last 8 characters of its firmware's SHA-256 |
| `eFuse: Secure Boot off` | In orange |
| `Not provisioned` | In orange |

The unit computes that hash from its own flash at every boot. Compare it with
the line of the app image, `kassigner-<version>-<board>.bin`, in
`SHA256SUMS`: not the `-full.bin` line. If the two agree, the firmware you
flashed is the one in the signed list. The firmware reports this hash itself,
so it vouches for a flash you made yourself, not for a unit others have had
([SECURITY.md](../SECURITY.md)).

Settings, About shows the same screen again at any time.

After it, every start shows STATELESS BY DESIGN for three seconds: use SD
cards only for backups, and only ones you trust
([SECURITY.md](../SECURITY.md)).

**Waveshare ESP32-S3-Touch-LCD-2: check the touch screen.** Some units report
touches nobody made: a screen opens by itself, or a letter appears while
typing. We have seen it on one of ours, and other owners of this screen have
reported it. It most likely comes from the touch screen itself, and KasSigner
cannot fully prevent it.

- **Its touch filter, on at every start, stops most of them.** Across the middle
  of the screen, hold a tap a little, about 0.2 seconds, and do not slide.
  Settings, Touch filter turns it off until the next start.
- **Before you use the unit with a real seed,** turn the filter off and leave
  the unit on Home for 15 minutes without touching it. If the screen changes by
  itself, the unit has the fault: ask the seller for another, and test that one
  too. A quiet test does not prove that a unit is good, because the fault comes
  and goes.

On any unit, read what you typed before you press OK, and check the address and
the amount before you confirm.

If a start-up check fails, the unit stops on a red screen that reads
`!!! PANIC !!!`, the reason ("Self-test failed", "Camera failed", "Decoder
failed" or "Generator failed") and `NO BOOT`. Power the unit off fully, then
start it again: every check runs again at each start, and a start that
reaches the boot screen has passed them all, except perhaps the motion
sensor's: without that sensor the camera and the touch screen give its share of
a new seed. If the red screen comes back, do not use the unit. On a Waveshare
ESP32-S3, "Camera failed" can also mean that no camera is fitted: the unit does
not start without one.

If the verification screen shows `Hash: not read` in red, the unit could not
check its own firmware. It waits for a tap and then starts, but nothing has
been verified: do not load a seed, and flash it again (a locked unit:
"Updating a locked unit" in [LOCKING.md](LOCKING.md)).

## 4. The SD card

The unit reads and writes FAT32. To prepare a card on the unit itself:
Settings, SD Card, "Format FAT32". It removes every file on the card, but
does not wipe their old data. Deleting a file on the unit does: it is
overwritten with zeros. A card's own controller can still keep old copies
where no overwrite reaches, so treat a card that held a backup as still
holding it.

What else can stay on a card:

- **A deleted file that was not erased.** On a card with many gigabytes of
  files outside folders, or a damaged one, the unit can stop before it has
  written over all of the old data. A failing card can also say that it took
  the zeros and not keep them, or not let them be read back. In each case the
  unit says "Deleted, not erased": the file is off the list, but its data may
  still be on the card.
- **What a save replaced.** Saving over a file, a photo included, can leave its
  old contents on such a card in the same ways. The unit does not say so.
- **The name and size of a deleted file.** A recovery tool can still show them,
  a short name without its first letter.
- **A save cut short,** by pulling the card out or by a power cut. The backup's
  data can be on the card with no name, so the unit cannot list or delete it,
  and a format does not wipe it. If that backup had no password, anyone with a
  recovery tool can read its words: overwrite the whole card on a computer, or
  destroy it.

Open a backup once before you trust it: Tools, Import / Export, Import, Import
from SD. After a save under a password the P4 offers to do it at once, with
"Check this backup?".

Making a seed, signing and backups are in the User Manual, a PDF in the
release.

## 5. Updating

Flash the new release's full image as in step 2, after checking it as in
step 1. Nothing is lost: a unit keeps no seed, no setting and no file in its
flash.

A locked unit (below) is updated another way: it takes only the firmware,
signed with its owner's key, and not the full image. See "Updating a locked
unit" in [LOCKING.md](LOCKING.md).

## 6. Locking the unit with your own key

A new unit is not provisioned: any firmware can be written to it over USB,
and its USB port stays open. Until it is locked it is for testing only.
Secure Boot changes that. You make a key, sign the release's Secure Boot
bootloader and firmware with it, and the chip then runs only what your key
has signed. Its verification screen says **Verified OK**, or **NOT SECURE**
with every hole left open named, or, with none open, **Check your keys** when
the chip trusts more than one key. **NOT SECURE** with "eFuse: read with
errors" means that the chip did not read its fuses well enough to say: restart
the unit. If it says so again, it still works, but it cannot tell you whether
it is locked.

- The key is yours alone. No project key is ever trusted on a unit, and the
  release is built with no key of any kind.
- It is permanent: the fuses it burns cannot be unburned.
- Lock a unit before trusting it with a seed ([SECURITY.md](../SECURITY.md)).

The release carries what you sign, unsigned, one bootloader per chip and
per P4 revision: `kassigner-<version>-esp32s3-secure-bootloader.bin`,
`kassigner-<version>-esp32p4-secure-bootloader.bin` for revision 1.3, and
`kassigner-<version>-esp32p4v3-secure-bootloader.bin` for revision 3.2. A
P4 of revision 3.2 needs one more fuse before the lock, and a P4 of
revision 3.1 must never be locked: [LOCKING.md](LOCKING.md) says why.

The step-by-step procedure, from making the key to checking the lock, is
[LOCKING.md](LOCKING.md). It assumes no experience with terminals, and says
which units it has been run on.

## Building it yourself

To rebuild the release's files and compare them byte for byte:
[REPRODUCIBLE.md](../REPRODUCIBLE.md). To build from source and flash a unit
directly: [CONTRIBUTING.md](../CONTRIBUTING.md).

For a Waveshare ESP32-S3 without the touch fault, the filter can be off at
the start: set `ON_AT_START` to `false` in
`firmware/kassigner-hal-esp32s3/src/waveshare/touch_filter.rs` before you build.
