// KasSigner — Air-gapped offline signing device for Kaspa
// Copyright (C) 2025-2026 KasSigner Project (kassigner@proton.me)
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The carriers, and an export and an extraction over them.
//!
//! A backup subtly wrong would show only the day the seed is needed, so
//! [`export`] reads its output back, both carriers, before it returns.
//! [`extract`] always reads both, since nobody is asked which was used and
//! a stale payload in one must not hide a good one in the other; which
//! opens is level 2's to find out.

use super::blob;
use super::exif::{self, ExifError, RANDOM};
use super::picture::{self, PictureError, Tables, Window};
use super::walk::KEY_SIZE;
use super::PAYLOAD_MAX;
use kassigner_jpeg::Error as JpegError;

/// Where the payload goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Carrier {
    /// The EXIF block: survives a re-save, lost when metadata is stripped.
    Descriptor,
    /// The coefficients: survives metadata stripping, lost on a re-save.
    Picture,
    /// Both at once: lost only when both happen.
    Both,
}

impl Carrier {
    pub const ALL: [Carrier; 3] = [Carrier::Descriptor, Carrier::Picture, Carrier::Both];

    /// The card's name.
    pub const fn label(self) -> &'static str {
        match self {
            Carrier::Descriptor => "Descriptor",
            Carrier::Picture => "Picture",
            Carrier::Both => "Both",
        }
    }

    /// Where it hides the backup.
    pub const fn description(self) -> &'static str {
        match self {
            Carrier::Descriptor => "In the photo's metadata",
            Carrier::Picture => "In the photo itself",
            Carrier::Both => "In the metadata and the photo",
        }
    }

    const fn metadata(self) -> bool {
        matches!(self, Carrier::Descriptor | Carrier::Both)
    }

    const fn coefficients(self) -> bool {
        matches!(self, Carrier::Picture | Carrier::Both)
    }
}

/// Why an export or an extraction was refused, by name, for the screen.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StegoError {
    /// Not a JPEG file.
    NotJpeg,
    /// A progressive or otherwise non-baseline JPEG, which Picture cannot use.
    Progressive,
    /// Too few usable coefficients for the payload.
    TooSmall,
    /// A frame larger than this device walks.
    TooLarge,
    /// A damaged header, or a scan cut short.
    Damaged,
    /// No EXIF block could be built that read back.
    Exif,
    /// The result did not read back as written.
    Verify,
    /// A payload, descriptor or buffer outside its bounds.
    Bounds,
}

impl From<JpegError> for StegoError {
    fn from(e: JpegError) -> Self {
        match e {
            JpegError::NotJpeg => StegoError::NotJpeg,
            JpegError::NotBaseline => StegoError::Progressive,
            JpegError::TooLarge => StegoError::TooLarge,
            JpegError::Malformed | JpegError::Truncated => StegoError::Damaged,
            JpegError::BufferTooSmall => StegoError::Bounds,
            // Optimized tables lacking a changed value's code: this photo
            // cannot carry it.
            JpegError::Unencodable => StegoError::TooSmall,
        }
    }
}

impl From<PictureError> for StegoError {
    fn from(e: PictureError) -> Self {
        match e {
            PictureError::Jpeg(j) => j.into(),
            PictureError::NoCapacity => StegoError::TooSmall,
            PictureError::Window | PictureError::BufferTooSmall => StegoError::Bounds,
            PictureError::NoPayload => StegoError::Verify,
        }
    }
}

impl From<ExifError> for StegoError {
    fn from(e: ExifError) -> Self {
        match e {
            ExifError::Build => StegoError::Exif,
            ExifError::BufferTooSmall => StegoError::Bounds,
            ExifError::Jpeg(j) => j.into(),
        }
    }
}

/// What goes into a photo.
pub struct Export<'a> {
    /// The caption, printable ASCII, at most
    /// [`super::DESCRIPTOR_WRITE_MAX`]; written by Descriptor and Both.
    pub descriptor: &'a [u8],
    /// The payload, [`blob`]'s v3 form, at most [`PAYLOAD_MAX`].
    pub payload: &'a [u8],
    /// The walk key level 2 derived from the descriptor.
    pub key: &'a [u8; KEY_SIZE],
    /// Random bytes for the software-export block.
    pub random: &'a [u8; RANDOM],
}

/// Room `out` needs past the photo and its EXIF block: the new block's
/// growth and the re-encoded scan's.
pub const OUT_EXTRA: usize = exif::APP1_EXTRA + 4096;

/// Write `file` to `out` with the export in it by `carrier`, read it back,
/// and return the length. `app1` is EXIF scratch, the photo's own block
/// plus [`exif::APP1_EXTRA`]; `tables` is filled here. `out` holds
/// `file.len()`, the photo's EXIF block and [`OUT_EXTRA`].
///
/// [`choose`], [`write`] and [`check`], one after the other: a pass over the
/// photo each. A unit runs them apart, as one pass can take it tens of
/// seconds.
///
/// # Errors
///
/// By name, as the screen says them.
pub fn export(
    file: &[u8],
    carrier: Carrier,
    export: &Export<'_>,
    window: &mut Window<'_>,
    tables: &mut Tables,
    app1: &mut [u8],
    out: &mut [u8],
) -> Result<usize, StegoError> {
    choose(file, carrier, export, window, tables)?;
    let len = write(file, carrier, export, window, tables, app1, out)?;
    check(&out[..len], carrier, export, window, tables)
}

/// [`export`]'s first pass: whether the export and the photo will do, and,
/// for a carrier in the picture, what [`write()`] is to change in it, left
/// in `window`.
///
/// # Errors
///
/// By name, as the screen says them.
pub fn choose(
    file: &[u8],
    carrier: Carrier,
    export: &Export<'_>,
    window: &mut Window<'_>,
    tables: &mut Tables,
) -> Result<(), StegoError> {
    if !super::descriptor_ok(export.descriptor)
        || export.payload.is_empty()
        || export.payload.len() > PAYLOAD_MAX
    {
        return Err(StegoError::Bounds);
    }
    if !kassigner_jpeg::segment::is_jpeg(file) {
        return Err(StegoError::NotJpeg);
    }
    if carrier.coefficients() {
        picture::choose(file, export.payload, export.key, window, tables)?;
    }
    Ok(())
}

/// [`export`]'s second pass: the photo written to `out` with the export in
/// it, `window` as [`choose`] left it. The length it returns is of a file
/// not yet read back: only [`check`] says it is good.
///
/// # Errors
///
/// By name, as the screen says them.
pub fn write(
    file: &[u8],
    carrier: Carrier,
    export: &Export<'_>,
    window: &Window<'_>,
    tables: &mut Tables,
    app1: &mut [u8],
    out: &mut [u8],
) -> Result<usize, StegoError> {
    // The picture first: its rewrite copies the head, where the metadata
    // then goes in place.
    let len = if carrier.coefficients() {
        picture::apply(file, export.key, window, tables, out)?
    } else {
        if out.len() < file.len() {
            return Err(StegoError::Bounds);
        }
        out[..file.len()].copy_from_slice(file);
        file.len()
    };

    if !carrier.metadata() {
        return Ok(len);
    }
    let n = exif::build(file, export.descriptor, export.payload, export.random, app1)?;
    Ok(exif::place(out, len, &app1[..n])?)
}

/// [`export`]'s third pass: the length of `written`, a finished file, once
/// every carrier `carrier` writes gives back what `export` put in it. No
/// photo is to be kept that did not pass it.
///
/// # Errors
///
/// `Verify` for one that does not.
pub fn check(
    written: &[u8],
    carrier: Carrier,
    export: &Export<'_>,
    window: &mut Window<'_>,
    tables: &mut Tables,
) -> Result<usize, StegoError> {
    if carrier.metadata()
        && (exif::read_payload(written) != Some(export.payload)
            || exif::read_descriptor(written) != Some(export.descriptor))
    {
        return Err(StegoError::Verify);
    }
    if carrier.coefficients() {
        let mut back = [0u8; PAYLOAD_MAX];
        let n = picture::extract(written, export.key, window, tables, &mut back)
            .map_err(|_| StegoError::Verify)?;
        if back[..n] != *export.payload {
            return Err(StegoError::Verify);
        }
    }
    Ok(written.len())
}

/// Each carrier's payload length in the caller's buffers, or `None`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Extracted {
    /// Bytes of the Picture carrier's payload in `picture_out`.
    pub picture: Option<usize>,
    /// Bytes of the Descriptor carrier's payload in `descriptor_out`.
    pub descriptor: Option<usize>,
}

impl Extracted {
    pub const fn any(&self) -> bool {
        self.picture.is_some() || self.descriptor.is_some()
    }
}

/// Read both carriers of `file` under `key`, the picture's payload into
/// `picture_out` and the metadata's into `descriptor_out`, each of a known
/// [`blob::shape`] or absent. A picture not baseline or damaged just has no
/// Picture payload; its metadata may still carry one.
///
/// # Errors
///
/// `NotJpeg`; `Bounds` for an output shorter than [`PAYLOAD_MAX`].
pub fn extract(
    file: &[u8],
    key: &[u8; KEY_SIZE],
    window: &mut Window<'_>,
    tables: &mut Tables,
    picture_out: &mut [u8],
    descriptor_out: &mut [u8],
) -> Result<Extracted, StegoError> {
    if !kassigner_jpeg::segment::is_jpeg(file) {
        return Err(StegoError::NotJpeg);
    }
    if picture_out.len() < PAYLOAD_MAX || descriptor_out.len() < PAYLOAD_MAX {
        return Err(StegoError::Bounds);
    }
    let picture = picture::extract(file, key, window, tables, &mut picture_out[..PAYLOAD_MAX])
        .ok()
        .filter(|&n| blob::shape(&picture_out[..n]).is_ok());
    let descriptor = exif::read_payload(file)
        .filter(|p| p.len() <= PAYLOAD_MAX && blob::shape(p).is_ok())
        .map(|p| {
            descriptor_out[..p.len()].copy_from_slice(p);
            p.len()
        });
    Ok(Extracted {
        picture,
        descriptor,
    })
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::super::picture::{bitmap_len, RANK_WINDOW};
    use super::*;
    use std::vec;
    use std::vec::Vec;

    const PHOTO: &[u8] = include_bytes!("../../../kassigner-jpeg/tests/fixtures/color_rst.jpg");
    const KEY: [u8; KEY_SIZE] = [7; KEY_SIZE];
    const RND: [u8; RANDOM] = [3, 5, 9, 11, 13, 17, 2, 0];

    /// The export of `payload` under one descriptor and key.
    fn of(payload: &[u8]) -> Export<'_> {
        Export {
            descriptor: b"Rocky at the beach, summer 2024",
            payload,
            key: &KEY,
            random: &RND,
        }
    }

    /// `f` with a window of the unit's size and fresh tables.
    fn lent<R>(f: impl FnOnce(&mut Window<'_>, &mut Tables) -> R) -> R {
        let mut coefficients = vec![0i16; RANK_WINDOW];
        let mut filled = vec![0u8; bitmap_len(RANK_WINDOW)];
        let mut changed = vec![0u8; bitmap_len(RANK_WINDOW)];
        let mut window = Window {
            coefficients: &mut coefficients,
            filled: &mut filled,
            changed: &mut changed,
        };
        let mut tables = Tables::EMPTY;
        f(&mut window, &mut tables)
    }

    /// The photo with `payload` in it by `carrier`.
    fn finished(carrier: Carrier, payload: &[u8]) -> Vec<u8> {
        let mut app1 = vec![0u8; 8192];
        let mut out = vec![0u8; PHOTO.len() + OUT_EXTRA];
        let n = lent(|window, tables| {
            export(
                PHOTO,
                carrier,
                &of(payload),
                window,
                tables,
                &mut app1,
                &mut out,
            )
        })
        .unwrap();
        out.truncate(n);
        out
    }

    /// A finished file goes back with its length only if what it carries is
    /// what was to be written: one byte of the payload changed, in the
    /// metadata or in the picture, is `Verify`, with Both whichever of the
    /// two it is in.
    #[test]
    fn a_finished_file_with_a_payload_byte_changed_is_refused() {
        let payload: [u8; 77] = core::array::from_fn(|i| i as u8 + 1);
        let mut changed = payload;
        changed[40] ^= 1;
        let check = |file: &[u8], carrier| {
            lent(|window, tables| super::check(file, carrier, &of(&payload), window, tables))
        };
        for carrier in Carrier::ALL {
            let good = finished(carrier, &payload);
            assert_eq!(check(&good, carrier), Ok(good.len()), "{carrier:?}");
        }

        // In the metadata: the byte changed where it lies in the file.
        for carrier in [Carrier::Descriptor, Carrier::Both] {
            let mut file = finished(carrier, &payload);
            let at = file
                .windows(payload.len())
                .position(|w| w == payload)
                .unwrap();
            file[at + 40] ^= 1;
            assert_eq!(exif::read_payload(&file), Some(&changed[..]));
            assert_eq!(
                check(&file, carrier),
                Err(StegoError::Verify),
                "{carrier:?}"
            );
        }

        // In the picture: the changed payload embedded whole, as its bits lie
        // all over the scan. With Both, the metadata put right again.
        for carrier in [Carrier::Picture, Carrier::Both] {
            let mut file = finished(carrier, &changed);
            if carrier == Carrier::Both {
                let at = file
                    .windows(changed.len())
                    .position(|w| w == changed)
                    .unwrap();
                file[at + 40] ^= 1;
                assert_eq!(exif::read_payload(&file), Some(&payload[..]));
            }
            assert_eq!(
                check(&file, carrier),
                Err(StegoError::Verify),
                "{carrier:?}"
            );
        }
    }
}
