// KasSigner — Air-gapped offline signing device for Kaspa
// Copyright (C) 2025-2026 KasSigner Project (kassigner@proton.me)
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The Descriptor carrier: the payload in `UserComment`, the descriptor in
//! `ImageDescription`, inside the photo's EXIF block.
//!
//! No camera writes a block of two entries, and the entry count was the
//! most telling feature over 1.3 million images in "Digital Image
//! Authentication from JPEG Headers". So the block is, by preference:
//!
//! 1. **The photo's own,** its TIFF block copied whole so every offset
//!    holds, with a new first directory appended: the photo's entries and
//!    our two, in tag order. The old directory stays, unreferenced, its
//!    own two of ours and their values zeroed: the metadata keeps nothing
//!    of the backup it replaces. The picture is the other carrier's.
//! 2. **A software-export block,** for a photo with none, or with one too
//!    large or too damaged to carry forward: then only the photo's
//!    orientation is taken from it. It names a program rather than a
//!    camera, which would not match a messaging app's quantization tables;
//!    program and date come from the caller's random bytes.
//! 3. **Two entries,** when the frame's size cannot be read: findable, but
//!    a backup that opens beats none.
//!
//! Each is read back before use; one that fails drops to the next.

use core::ops::Range;

use kassigner_jpeg::exif::{tag, Field, Kind, Tiff, Writer, USER_COMMENT_CHARSET};
use kassigner_jpeg::segment;
use kassigner_jpeg::Error as JpegError;

/// Program names for the software-export block: ordinary re-encoders with
/// no header signature of their own.
pub const SOFTWARE: [&str; 8] = [
    "GIMP 2.10.38",
    "ImageMagick 7.1.1-39",
    "Paint.NET 5.1.2",
    "IrfanView 4.70",
    "XnView MP 1.8.3",
    "darktable 4.8.1",
    "digiKam 8.4.0",
    "Photos 1.0",
];

/// Random bytes the template draws its program name and date from.
pub const RANDOM: usize = 8;

/// Room past the host block that [`build`] asks of `out`: enough for a new
/// directory of 140 host entries and our two, with our data at its longest.
/// A larger directory needs a larger `out` or drops to the next builder.
pub const APP1_EXTRA: usize = 2048;

/// Bytes the software-export or minimal block takes at most.
pub const APP1_TEMPLATE_MAX: usize = 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExifError {
    /// None of the three builders produced a block that read back.
    Build,
    /// The output cannot hold the block.
    BufferTooSmall,
    Jpeg(JpegError),
}

impl From<JpegError> for ExifError {
    fn from(e: JpegError) -> Self {
        ExifError::Jpeg(e)
    }
}

/// The two tags this carrier owns.
const OURS: [u16; 2] = [tag::IMAGE_DESCRIPTION, tag::USER_COMMENT];

/// The payload in a photo's `UserComment`, after its character-set field.
pub fn read_payload(file: &[u8]) -> Option<&[u8]> {
    let seg = segment::exif_app1(file)?;
    let t = Tiff::of_app1(&file[seg.start..seg.end])?;
    let p = t.user_comment()?;
    (!p.is_empty()).then_some(p)
}

/// The caption in a photo's `ImageDescription`.
pub fn read_descriptor(file: &[u8]) -> Option<&[u8]> {
    let seg = segment::exif_app1(file)?;
    let t = Tiff::of_app1(&file[seg.start..seg.end])?;
    t.ascii(tag::IMAGE_DESCRIPTION)
}

/// Build the block for `file` into `out`: the photo's own carried forward,
/// else the software-export one (named and dated from `random`, turned as
/// the photo's own block says), else the
/// minimal one, each read back first. Returns the block's length.
///
/// # Errors
///
/// `Build` when nothing reads back; `BufferTooSmall` for an `out` shorter
/// than the host block plus [`APP1_EXTRA`], or than [`APP1_TEMPLATE_MAX`].
pub fn build(
    file: &[u8],
    descriptor: &[u8],
    payload: &[u8],
    random: &[u8; RANDOM],
    out: &mut [u8],
) -> Result<usize, ExifError> {
    if let Some(seg) = segment::exif_app1(file) {
        let host = &file[seg.start..seg.end];
        if out.len() < host.len() + APP1_EXTRA {
            return Err(ExifError::BufferTooSmall);
        }
        if let Ok(n) = carry_forward(host, descriptor, payload, out) {
            if reads_back(&out[..n], descriptor, payload) {
                return Ok(n);
            }
        }
    }
    if out.len() < APP1_TEMPLATE_MAX {
        return Err(ExifError::BufferTooSmall);
    }
    if let Some(size) = segment::dimensions(file) {
        let turned = orientation(file);
        if let Ok(n) = template(descriptor, payload, size, turned, random, out) {
            if reads_back(&out[..n], descriptor, payload) {
                return Ok(n);
            }
        }
    }
    if let Ok(n) = minimal(descriptor, payload, out) {
        if reads_back(&out[..n], descriptor, payload) {
            return Ok(n);
        }
    }
    Err(ExifError::Build)
}

/// Whether a built block gives back exactly what went in.
fn reads_back(app1: &[u8], descriptor: &[u8], payload: &[u8]) -> bool {
    let Some(t) = Tiff::of_app1(app1) else {
        return false;
    };
    t.ascii(tag::IMAGE_DESCRIPTION) == Some(descriptor) && t.user_comment() == Some(payload)
}

/// Put `app1` after the leading APP0s of the JPEG in `buf[..len]`, every
/// old EXIF block taken out, and return the new length. In place, since for
/// Both `buf` already holds the re-encoded photo. `buf` holds at least
/// `len + app1.len()`; what the photo leaves past its new length is zeroed.
pub fn place(buf: &mut [u8], len: usize, app1: &[u8]) -> Result<usize, ExifError> {
    if len > buf.len() || buf.len() - len < app1.len() {
        return Err(ExifError::BufferTooSmall);
    }
    if !segment::is_jpeg(&buf[..len]) {
        return Err(ExifError::Jpeg(JpegError::NotJpeg));
    }
    let before = len;
    let len = take_out(buf, len, &mut 0);
    // Where ours goes: after the leading APP0s.
    let at = segment::segments(&buf[..len])
        .find(|s| s.marker != segment::APP0)
        .map_or(len, |s| s.start);
    if segment::scan_start(&buf[..len]).is_none() {
        return Err(ExifError::Jpeg(JpegError::Malformed));
    }
    buf.copy_within(at..len, at + app1.len());
    buf[at..at + app1.len()].copy_from_slice(app1);
    let len = len + app1.len();
    // A photo made shorter leaves its old end past the length, where a
    // caller that wipes the photo it was given does not reach.
    if len < before {
        buf[len..before].fill(0);
    }
    Ok(len)
}

/// Take every EXIF block out of `buf[..len]`, and return the new length. One
/// walk of the header, and each byte that stays is moved once at most: a photo
/// made with thousands of blocks, taken out one at a time, could outlast a
/// unit's watchdog. `work` goes up by the segments looked at, and the bytes
/// passed between them and moved.
fn take_out(buf: &mut [u8], len: usize, work: &mut usize) -> usize {
    // What stays is in place up to `to`; still to come are `fills` fill
    // bytes, and then all from `from` on.
    let (mut to, mut fills, mut from) = (0, 0, 0);
    let mut at = 2;
    while let Some(seg) = segment::segment_from(&buf[..len], at) {
        let passed = &buf[at..seg.start];
        *work += 1 + passed.len();
        if segment::is_exif(&buf[..len], &seg) {
            let before = passed.iter().rev().take_while(|&&b| b == 0xFF).count();
            let keep = from..seg.start - before;
            if !keep.is_empty() {
                to = settle(buf, to, fills, keep, work);
                fills = 0;
            }
            fills += before;
            from = seg.end;
            // The last fill byte now comes just before what follows the
            // block, and is read again with it.
            if fills > 0 {
                fills -= 1;
                from -= 1;
                buf[from] = 0xFF;
            }
            at = from;
        } else if seg.marker == segment::SOS {
            break;
        } else {
            at = seg.end;
        }
    }
    settle(buf, to, fills, from..len, work)
}

/// Put `fills` fill bytes at `to` and `buf[part]` after them, and return
/// where they end. `work` goes up by the bytes written.
fn settle(buf: &mut [u8], to: usize, fills: usize, part: Range<usize>, work: &mut usize) -> usize {
    let start = to + fills;
    let end = start + part.len();
    if part.start != start {
        buf[to..start].fill(0xFF);
        buf.copy_within(part, start);
        *work += end - to;
    }
    end
}

/// Builder 1: the host's block carried forward with our two entries.
fn carry_forward(
    host: &[u8],
    descriptor: &[u8],
    payload: &[u8],
    out: &mut [u8],
) -> Result<usize, ExifError> {
    let t = Tiff::of_app1(host).ok_or(ExifError::Build)?;
    let block = t.bytes();
    let ifd0 = t.ifd0().ok_or(ExifError::Build)?;
    let n = t.entry_count(ifd0).ok_or(ExifError::Build)?;
    if n > 200 {
        return Err(ExifError::Build);
    }
    let kept = t.entries(ifd0).filter(|e| !OURS.contains(&e.tag)).count();
    let total = u16::try_from(kept + 2).map_err(|_| ExifError::Build)?;

    let mut w = Writer::new(out, t.little_endian)?;
    // The host block after its header, where it sat: its offsets hold.
    w.put(&block[8..])?;
    // But not what ours replace: a backup's sealed seed and descriptor,
    // which would stay readable in the file. Value first, then entry.
    for e in t.entries(ifd0).filter(|e| OURS.contains(&e.tag)) {
        if let (Some(len), Some(at)) = (e.value_len(), t.u32_at(e.at + 8)) {
            if let (true, Ok(at)) = (len > 4, usize::try_from(at)) {
                w.erase(at, len);
            }
        }
        w.erase(e.at, e.raw.len());
    }
    w.align()?;
    let new_ifd0 = w.offset();
    let desc_store = descriptor.len() + 1;
    let uc_store = USER_COMMENT_CHARSET + payload.len();
    let data = new_ifd0 + 2 + usize::from(total) * 12 + 4;
    let desc_at = data;
    let uc_at = data + desc_store;

    w.ifd(total)?;
    let mut wrote_desc = false;
    let mut wrote_uc = false;
    let mut hosts = t
        .entries(ifd0)
        .filter(|e| !OURS.contains(&e.tag))
        .peekable();
    for _ in 0..total {
        let host_tag = hosts.peek().map_or(u16::MAX, |e| e.tag);
        let desc_tag = if wrote_desc {
            u16::MAX
        } else {
            tag::IMAGE_DESCRIPTION
        };
        let uc_tag = if wrote_uc {
            u16::MAX
        } else {
            tag::USER_COMMENT
        };
        if desc_tag <= host_tag && desc_tag <= uc_tag {
            write_description(&mut w, descriptor, desc_at)?;
            wrote_desc = true;
        } else if uc_tag <= host_tag {
            w.entry(
                tag::USER_COMMENT,
                Kind::Undefined,
                uc_store as u32,
                Field::Offset(uc_at as u32),
            )?;
            wrote_uc = true;
        } else if let Some(e) = hosts.next() {
            w.raw_entry(&e)?;
        }
    }
    // The next-directory pointer as the host had it: the thumbnail survives.
    w.next_ifd(t.next_ifd(ifd0).unwrap_or(0))?;
    debug_assert_eq!(w.offset(), desc_at);
    write_description_data(&mut w, descriptor)?;
    w.put(&[0u8; USER_COMMENT_CHARSET])?;
    w.put(payload)?;
    w.set_ifd0(new_ifd0 as u32);
    Ok(w.finish()?)
}

/// `ImageDescription`'s entry: inline when text and NUL fit four bytes, else
/// at `at`, whose slot is reserved either way so later offsets hold.
fn write_description(w: &mut Writer<'_>, descriptor: &[u8], at: usize) -> Result<(), ExifError> {
    let store = descriptor.len() + 1;
    if store <= 4 {
        let mut inline = [0u8; 4];
        inline[..descriptor.len()].copy_from_slice(descriptor);
        w.entry(
            tag::IMAGE_DESCRIPTION,
            Kind::Ascii,
            store as u32,
            Field::Inline(inline),
        )?;
    } else {
        w.entry(
            tag::IMAGE_DESCRIPTION,
            Kind::Ascii,
            store as u32,
            Field::Offset(at as u32),
        )?;
    }
    Ok(())
}

/// `ImageDescription`'s data slot: text and NUL, or as many zeros if inline.
fn write_description_data(w: &mut Writer<'_>, descriptor: &[u8]) -> Result<(), ExifError> {
    let store = descriptor.len() + 1;
    if store <= 4 {
        w.put(&[0u8; 4][..store])?;
    } else {
        w.put(descriptor)?;
        w.put(&[0])?;
    }
    Ok(())
}

/// A plausible `YYYY:MM:DD HH:MM:SS` from random bytes: a unit has no
/// clock, and no two photos should share it.
pub fn date_time(random: &[u8; RANDOM]) -> [u8; 19] {
    let year = 2019 + u32::from(random[0] % 7);
    let month = 1 + u32::from(random[1] % 12);
    let day = 1 + u32::from(random[2] % 28);
    let hour = 6 + u32::from(random[3] % 17);
    let minute = u32::from(random[4] % 60);
    let second = u32::from(random[5] % 60);
    let mut out = *b"0000:00:00 00:00:00";
    let two = |o: &mut [u8], v: u32| {
        o[0] = b'0' + ((v / 10) % 10) as u8;
        o[1] = b'0' + (v % 10) as u8;
    };
    two(&mut out[0..2], year / 100);
    two(&mut out[2..4], year % 100);
    two(&mut out[5..7], month);
    two(&mut out[8..10], day);
    two(&mut out[11..13], hour);
    two(&mut out[14..16], minute);
    two(&mut out[17..19], second);
    out
}

/// Which way up the photo's own block says it is, 1 to 8: upright, 1, with
/// no block, or one that cannot be read or says anything else. For a block
/// built in its place: a photo taken on its side would show on its side.
fn orientation(file: &[u8]) -> u16 {
    let said = || {
        let seg = segment::exif_app1(file)?;
        let t = Tiff::of_app1(&file[seg.start..seg.end])?;
        let e = t.find(t.ifd0()?, tag::ORIENTATION)?;
        if e.kind() != Some(Kind::Short) || e.count != 1 {
            return None;
        }
        u16::try_from(t.field_u32(&e)?).ok()
    };
    said().filter(|o| (1..=8).contains(o)).unwrap_or(1)
}

/// Builder 2: a software-export block, little-endian.
fn template(
    descriptor: &[u8],
    payload: &[u8],
    (width, height): (u16, u16),
    orientation: u16,
    random: &[u8; RANDOM],
    out: &mut [u8],
) -> Result<usize, ExifError> {
    let software = SOFTWARE[usize::from(random[6]) % SOFTWARE.len()].as_bytes();
    let date = date_time(random);
    let desc_store = descriptor.len() + 1;
    let sw_store = software.len() + 1;
    let uc_store = USER_COMMENT_CHARSET + payload.len();

    let mut w = Writer::new(out, true)?;
    let ifd0 = w.offset();
    const N0: u16 = 9;
    const N1: u16 = 5;
    let data = ifd0 + 2 + usize::from(N0) * 12 + 4;
    let desc_at = data;
    let xres_at = desc_at + desc_store;
    let yres_at = xres_at + 8;
    let sw_at = yres_at + 8;
    let date_at = sw_at + sw_store;
    let uc_at = date_at + 20;
    let mut exif_at = uc_at + uc_store;
    if exif_at % 2 == 1 {
        exif_at += 1;
    }

    w.ifd(N0)?;
    write_description(&mut w, descriptor, desc_at)?;
    w.short(tag::ORIENTATION, orientation)?;
    w.entry(
        tag::X_RESOLUTION,
        Kind::Rational,
        1,
        Field::Offset(xres_at as u32),
    )?;
    w.entry(
        tag::Y_RESOLUTION,
        Kind::Rational,
        1,
        Field::Offset(yres_at as u32),
    )?;
    w.short(tag::RESOLUTION_UNIT, 2)?;
    w.entry(
        tag::SOFTWARE,
        Kind::Ascii,
        sw_store as u32,
        Field::Offset(sw_at as u32),
    )?;
    w.entry(
        tag::DATE_TIME,
        Kind::Ascii,
        20,
        Field::Offset(date_at as u32),
    )?;
    w.long(tag::EXIF_IFD, exif_at as u32)?;
    w.entry(
        tag::USER_COMMENT,
        Kind::Undefined,
        uc_store as u32,
        Field::Offset(uc_at as u32),
    )?;
    w.next_ifd(0)?;

    write_description_data(&mut w, descriptor)?;
    for _ in 0..2 {
        w.u32(72)?;
        w.u32(1)?;
    }
    w.put(software)?;
    w.put(&[0])?;
    w.put(&date)?;
    w.put(&[0])?;
    w.put(&[0u8; USER_COMMENT_CHARSET])?;
    w.put(payload)?;
    w.align()?;
    debug_assert_eq!(w.offset(), exif_at);

    w.ifd(N1)?;
    w.entry(
        tag::EXIF_VERSION,
        Kind::Undefined,
        4,
        Field::Inline(*b"0232"),
    )?;
    w.entry(
        tag::FLASHPIX_VERSION,
        Kind::Undefined,
        4,
        Field::Inline(*b"0100"),
    )?;
    w.short(tag::COLOR_SPACE, 1)?;
    w.long(tag::PIXEL_X_DIMENSION, u32::from(width))?;
    w.long(tag::PIXEL_Y_DIMENSION, u32::from(height))?;
    w.next_ifd(0)?;
    w.set_ifd0(ifd0 as u32);
    Ok(w.finish()?)
}

/// Builder 3: our two entries and nothing else.
fn minimal(descriptor: &[u8], payload: &[u8], out: &mut [u8]) -> Result<usize, ExifError> {
    let desc_store = descriptor.len() + 1;
    let uc_store = USER_COMMENT_CHARSET + payload.len();
    let mut w = Writer::new(out, true)?;
    let ifd0 = w.offset();
    let data = ifd0 + 2 + 2 * 12 + 4;
    w.ifd(2)?;
    write_description(&mut w, descriptor, data)?;
    w.entry(
        tag::USER_COMMENT,
        Kind::Undefined,
        uc_store as u32,
        Field::Offset((data + desc_store) as u32),
    )?;
    w.next_ifd(0)?;
    write_description_data(&mut w, descriptor)?;
    w.put(&[0u8; USER_COMMENT_CHARSET])?;
    w.put(payload)?;
    w.set_ifd0(ifd0 as u32);
    Ok(w.finish()?)
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use std::vec;

    /// A photo in pieces.
    type Pieces<'a> = &'a [&'a [u8]];

    const SOI: &[u8] = b"\xFF\xD8";
    const APP0: &[u8] = b"\xFF\xE0\0\x04JF";
    /// An APP1 that is no EXIF.
    const XMP: &[u8] = b"\xFF\xE1\0\x06http";
    const OLD: &[u8] = b"\xFF\xE1\0\x0CExif\0\0abcd";
    /// The smallest an EXIF block can be.
    const EMPTY: &[u8] = b"\xFF\xE1\0\x08Exif\0\0";
    const NEW: &[u8] = b"\xFF\xE1\0\x0BExif\0\0new";
    const DQT: &[u8] = b"\xFF\xDB\0\x05qqq";
    /// The scan and the end, with what looks like a block inside: past the
    /// header, so no block.
    const SCAN: &[u8] = b"\xFF\xDA\0\x03sdata\xFF\xE1\0\x08Exif\0\0\xFF\xD9";
    const FILL: &[u8] = b"\xFF";

    /// **Every old block goes, ours comes after the leading APP0s, and the
    /// rest stays as it was, in order.** With none, one or several, together,
    /// between other segments, after fill bytes, and thousands. What a
    /// shorter photo leaves past its end is zeros, and no more is touched.
    #[test]
    fn old_blocks_go_and_the_rest_stays_in_order() {
        let many = vec![EMPTY; 5_000];
        let mut thousands = vec![SOI, APP0];
        thousands.extend(&many);
        thousands.push(XMP);
        thousands.extend(&many);
        thousands.extend([DQT, SCAN]);
        let cases: [(&str, Pieces<'_>, Pieces<'_>); 9] = [
            (
                "none",
                &[SOI, APP0, DQT, SCAN],
                &[SOI, APP0, NEW, DQT, SCAN],
            ),
            ("one", &[SOI, OLD, DQT, SCAN], &[SOI, NEW, DQT, SCAN]),
            (
                "one, not first",
                &[SOI, APP0, DQT, OLD, SCAN],
                &[SOI, APP0, NEW, DQT, SCAN],
            ),
            (
                "several together",
                &[SOI, APP0, OLD, EMPTY, OLD, DQT, SCAN],
                &[SOI, APP0, NEW, DQT, SCAN],
            ),
            (
                "between others",
                &[SOI, OLD, APP0, EMPTY, APP0, OLD, XMP, OLD, DQT, EMPTY, SCAN],
                &[SOI, APP0, APP0, NEW, XMP, DQT, SCAN],
            ),
            (
                "after fill bytes",
                &[
                    SOI, APP0, FILL, OLD, FILL, FILL, EMPTY, DQT, FILL, OLD, SCAN,
                ],
                &[SOI, APP0, FILL, FILL, FILL, NEW, DQT, FILL, SCAN],
            ),
            // The fill byte and what follows the block read as a segment, of
            // a kind no program writes.
            (
                "a fill byte, then no marker",
                &[SOI, FILL, OLD, b"\x20\0\x04zz", OLD, DQT, SCAN],
                &[SOI, NEW, FILL, b"\x20\0\x04zz", DQT, SCAN],
            ),
            // Each fill byte joins a block cut off from its marker's first
            // byte, once the block between them is gone.
            (
                "fill bytes, then blocks cut",
                &[SOI, &[0xFF; 3], OLD, &EMPTY[1..], &OLD[1..], DQT, SCAN],
                &[SOI, FILL, NEW, DQT, SCAN],
            ),
            ("thousands", &thousands, &[SOI, APP0, NEW, XMP, DQT, SCAN]),
        ];
        for (what, photo, expected) in cases {
            let (photo, expected) = (photo.concat(), expected.concat());
            let mut buf = photo.clone();
            buf.extend([0xEE; 40]);
            let n = place(&mut buf, photo.len(), NEW).unwrap();
            assert!(buf[..n] == expected, "{what}");
            let before = photo.len().max(n);
            assert!(buf[n..before].iter().all(|&b| b == 0), "{what}: zeros");
            assert!(buf[before..].iter().all(|&b| b == 0xEE), "{what}: past it");
        }
    }

    /// **The work grows with the photo and not with its blocks times it**:
    /// counted, each byte passed over or moved once at most, fill bytes too.
    /// Taken out one at a time from the start, these blocks moved the photo
    /// behind them thousands of times, past a unit's watchdog.
    #[test]
    fn a_photo_of_thousands_of_blocks_is_gone_through_once() {
        for blocks in [0, 1, 100, 5_000] {
            for fills in [0, 3] {
                let mut photo = [SOI, &vec![0xFF; fills * 10_000]].concat();
                for _ in 0..blocks {
                    photo.extend(&vec![0xFF; fills]);
                    photo.extend(EMPTY);
                    photo.extend(&EMPTY[1..]);
                    photo.extend(XMP);
                }
                photo.extend([DQT, SCAN, &[0x55; 200_000]].concat());
                let len = photo.len();
                let mut work = 0;
                take_out(&mut photo, len, &mut work);
                assert!(work <= 2 * len, "{blocks} blocks, {fills}: {work}");
            }
        }
    }
}
