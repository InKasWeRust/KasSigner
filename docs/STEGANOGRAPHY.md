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

# The Invisible Vault

How KasSigner hides your seed in plain sight.

Imagine you lose everything: fire, flood, theft. The unit is gone, the metal
plate melted, the safe opened. Now imagine your seed also lives inside a photo
of your dog. It sits on your cloud drive, in your email, on a USB stick, on an
old phone. Not one copy: twenty. Nobody can tell, because they are photos.

The photo is the vault, and the caption you wrote for it, "Rocky at the beach,
summer 2024", is the key. It reads as an ordinary caption. That is the whole
trick.

## Many copies, not one clever file

The safety does not come from one perfect file. It comes from many, spread
over places that fail in different ways. Some copies will lose their metadata,
some will be compressed again, some accounts will close. Losing any one costs
nothing, so make a lot of them and keep them where your photos already live.

What makes scattering them safe is that a photo alone opens nothing that
matters. The words inside are encrypted, and the wallet that holds your funds
sits behind a passphrase that is in no file at all.

## The carriers

A backup hides in one of two places, or both. They survive opposite things,
which is why there are two.

| Carrier | Where the backup goes |
| --- | --- |
| **Descriptor** | The photo's EXIF metadata: the backup in `UserComment`, the descriptor as the caption in `ImageDescription`, where anyone can read it. The picture itself is not touched. |
| **Picture** | The image's own compressed data, along a path only the descriptor gives. The descriptor is written nowhere in the file. |
| **Both** | Both, in one pass, under the same descriptor. The strongest single copy. |

| What happens to the file | Descriptor | Picture | Both |
| --- | --- | --- | --- |
| Copied as a file: USB stick, SD card, a cloud drive that keeps the original, an email attachment | Opens | Opens | Opens |
| Metadata stripped | Lost | Usually opens | Usually opens |
| Edited, filtered or saved again | If the metadata is kept | Lost | If the metadata is kept |
| Sent through a messaging app or posted on social media | Lost | May open | May open |
| A screenshot, resized, or converted to another format | Lost | Lost | Lost |

Apps that strip metadata usually compress the photo again too, so a Picture
copy there may open, never will. Some tools that only strip metadata also
rewrite the picture's edges, and that can lose a Picture copy as well. Before
you trust a channel, send one copy through it, bring it back and open it on the
unit.

## Three layers

Someone after your funds has to get past all three. They are not equally
strong, and the third carries the weight.

1. **Which photo?** One among thousands, looking like the rest. A Descriptor
   backup keeps the photo's own metadata, camera details and thumbnail
   included; a photo with none, like a screenshot, gets what a photo program
   would write. So does one whose metadata is damaged or too large to leave
   room for the backup: it keeps which way up it is, and loses the rest. This
   stops a casual look, not a trained analyst with the right tools.
2. **Which descriptor?** With Descriptor it is the photo's caption, readable
   by anyone: what protects it is that nobody knows it is a password. That is
   obscurity, not a wall. With Picture it is written nowhere and has to be
   guessed. Either way there is no partial answer, only right or wrong.
3. **Which passphrase?** The BIP39 passphrase is in no photo, no print and no
   file the unit writes. The words alone open a different wallet: keep a
   little in it, so it looks real. This is the wall.

## The recovery hint

A passphrase only works if you remember it, years from now. So a backup can
carry a hint: a question whose answer is your passphrase, one of three ready
ones or your own, up to 64 characters. It is sealed with the words in the
same container, and shown only after the photo opens.

The hint covers the passphrase, nothing else. It sits behind the descriptor:
lose the descriptor, and the hint goes with it.

## The printed copy

Print the photo, on paper, and write the descriptor on the back, exactly as
the unit shows it before you tap USE, as people have labelled photos for a
hundred years. A single word too long for one line of the screen goes on to the
next: write it as one word.

Paper survives everything that destroys a file: no metadata to strip, no
compression, no account to close. And it answers the two questions your memory
will not, ten years from now: which photo was it, and what was the
descriptor? A Picture copy keeps no descriptor of its own, so without a print
or your memory it cannot be opened.

A print is safe in the open: in an album, in a book, framed on the wall. Whoever
finds it has a photo and a caption. The print holds no seed: a scan of it is a
new image and opens nothing. It points you to the file, and the files hold the
rest.

## Using it

The steps are in the User Manual, "Backup: hidden in a photo":

- **Hide:** Seeds › Export › Steganography. Pick the carrier, the photo, the
  descriptor and the hint. The result is read back and compared before the
  photo is replaced; if it does not match, nothing is written. Spaces at the
  descriptor's ends are left out, and two together are refused: neither can be
  read back from the screen or from a print. A photo that comes out over
  2,000,000 bytes is refused, as releases before 1.1.4 would not open it: a
  backup can add a few hundred. Once it is saved, the P4 asks "Check this
  backup?": Yes asks for the descriptor again and opens the backup from the
  card.
- **Open:** Tools › Import / Export › Import › Stego Import. Pick the photo and
  give the descriptor. The unit reads both carriers and says where it found
  the backup.

Some photos hold a second image after the first, such as the HDR photos some
phones take. With Picture or Both the first one opens as before, but programs
may no longer find the second, and the HDR effect goes with it. For such a
photo use Descriptor, or save it again first as an ordinary JPEG.

Use a fresh photo for each backup. A Picture backup cannot be seen, not even
by the unit, so nothing warns you before it is hidden over. With Descriptor
or Both, a photo that already holds a backup in its metadata asks OVERWRITE?
and then that backup's own descriptor.

Photos made by v1.0.5 to v1.0.7 still open, except one whose descriptor came from
a .TXT file with accents or more than one line. Those made by v1.0.4 or earlier
do not: the unit says "Unknown format". It cannot check their descriptor either,
so it will not hide a new backup over one with Descriptor or Both: use another
photo.

Both kinds open on v1.0.7, on an M5Stack CoreS3 or a Waveshare ESP32-S3: it does
not run on the P4. It opens no photo over 2,000,000 bytes.

Open every copy before you trust it, and check that the passphrase gives the
addresses you expect. A backup you have never opened is not a backup. The P4's
own check opens the photo on its card and compares the words: it says nothing
of the passphrase, nor of a copy you make later.

## If a photo made with 1.1.3 or earlier does not open

Two faults, fixed in 1.1.4, could do this. In both the backup is still there:
do not delete the photo, and do not save over it. If the unit says "Unknown
format", it is neither: see the photos of v1.0.4 or earlier, above.

**The photo came out too large.** The unit could make a photo a little over
2,000,000 bytes, say BACKUP HIDDEN, and then not open it. Update the unit to
1.1.4, which does, and hide the seed again in a smaller photo.

**The descriptor you copied from the unit's screen is not the one you typed.**
The screen could leave part of it out: spaces at its ends, one of two spaces
where a line of the screen ended, or, in one with very long words, the last of
them.

- With Descriptor or Both, a program that shows a photo's caption shows all its
  words. It cannot show a space at the end.
- With Picture, start from your copy. If the screen left words out, the photo
  does not open without them.
- If the words alone do not open the photo, type them again with one space at
  the end, then more, or one at the start; then with two spaces where a line of
  the screen ended. The unit takes them exactly as typed.

## Technical specification

### The sealed container

Words and hint are sealed together in one container, the same format as an SD
backup, with its own purpose so the two never open as each other.

| Offset | Size | Field |
| --- | --- | --- |
| `0x00` | 4 | Magic, `KAS\x06` |
| `0x04` | 1 | Version, 1 |
| `0x05` | 1 | Purpose, 8: steganography |
| `0x06` | 1 | KDF, 1: PBKDF2-HMAC-SHA256, 100,000 iterations |
| `0x07` | 2 | Plaintext length, little-endian |
| `0x09` | 16 | Salt, fresh for every photo |
| `0x19` | 12 | Nonce, fresh for every photo |
| `0x25` | length | Ciphertext, AES-256-GCM |
| end | 16 | Authentication tag |

The key is 32 bytes of PBKDF2-HMAC-SHA256 over the descriptor's bytes. Its
salt is the container's salt followed by the purpose byte, 17 bytes in all.
Always PBKDF2, the P4 included: a photo should outlive the unit that made it,
and every unit opens PBKDF2. The associated data is the header through the
salt, so a container with any byte changed does not open.

The plaintext:

```text
[words: u8] [index: u16 LE] × words [hint: ASCII, 0 to 64 bytes]
```

The hint is whatever follows the indices: no separator, and no hint is no
bytes.

### What is hidden

Not the container as it is. Its first six bytes, magic, version and purpose,
are the same in every backup, a string a search would find in a folder of
photos. They are taken off going in and put back coming out, so what is
hidden begins with the KDF byte and the length, and a random salt follows.

Older shapes are never written. The one from v1.0.5 to v1.0.7 begins with the
seed's length, and opens. The one from v1.0.0 to v1.0.4 begins with base64
text: the unit recognises it and does not open it, because the container
inside is one it no longer reads. Open such a photo on v1.0.7. The first byte
tells the shapes apart without a key.

### The Descriptor carrier

The backup goes in EXIF `UserComment` (type `UNDEFINED`, an 8-byte zero
charset, then raw bytes); the descriptor in `ImageDescription`. The EXIF
block is, by preference:

1. **The photo's own**, copied whole so every offset holds, with a new first
   directory: its entries and the two new ones, in tag order.
2. **A software-export block**, for a photo with none: a program's, not a
   camera's, with a program and date from the unit's random bytes. It also
   replaces a block that is damaged, or so large that the backup does not fit
   beside it in the 65,535 bytes a block can have. Then the photo's
   orientation is kept, if it can be read, and the rest of its metadata is
   lost: the date, the place, the camera and the thumbnail.
3. **Two entries alone**, when the frame's size cannot be read: easier to
   find, but a backup that opens beats none.

Each is read back before use; one that fails drops to the next. The image
data is copied byte for byte.

### The Picture carrier

The backup goes in the non-zero AC coefficients of the JPEG's own scan. Each
carries the low bit of its magnitude; to carry the other bit, the magnitude
drops by one toward zero (F5's rule), which moves values as quantization does
rather than pairing them up for a chi-square test to see. A `±1` that drops to
`0` carries nothing and is skipped by both writer and reader. The payload is
preceded by its length in two bytes, big-endian.

The coefficients are visited in a keyed order spread over the whole picture:
a four-round Feistel permutation of their positions, with cycle walking,
keyed by `SHA-256("KasSigner-stego-perm-v1" || descriptor)`. The order hides
nothing; the seal does. A wrong descriptor walks a different path and finds
nothing, which looks exactly like no backup.

Baseline sequential JPEG only. A progressive photo is refused by name.

### Export and import

An export reads its own result back, each carrier it wrote, before the photo is
written. An import always reads both carriers, so a stale payload in one
cannot hide a good one in the other, and a photo with two different backups
under one descriptor offers both.

| Limit | Value |
| --- | --- |
| Descriptor, written | printable ASCII, up to 64 characters, no space at either end and no two together |
| Descriptor, read | printable ASCII, up to 128 characters, taken exactly as typed; from a caption file, its first line without the spaces at its ends |
| Hint | up to 64 characters |
| Photo, to hide in | JPEG, baseline for Picture and Both, up to 2,000,000 bytes, and no more than that with the backup in it; Picture and Both also refuse one of more than about 25 to 51 megapixels, by its colour format |
| Photo, to open | JPEG, up to 2,004,096 bytes; a larger one is not listed |

The unit names what went wrong: Progressive JPEG, Photo too small, Photo too
large, Not a JPEG, Photo damaged, Verify failed, EXIF failed.

### Stated plainly

- Layer 1 stops a casual look, not a trained analyst. Steganalysis is a
  mature field.
- PBKDF2 is not memory-hard. With Descriptor that hardly matters, since the
  password is in the photo; with Picture it has to be guessed.
- The passphrase is what protects the funds. Everything else buys time.

### In the code

| Where | What |
| --- | --- |
| `crates/kassigner-jpeg` | JPEG and EXIF as their specifications define them |
| `crates/kassigner-protocol/src/stego/` | The carriers, the keyed walk, what is hidden |
| `crates/kassigner-crypto/src/stego.rs` | Sealing and opening, the walk key |
| `firmware/kassigner-fw/src/flow/stego.rs` | Hide and open on the unit |
