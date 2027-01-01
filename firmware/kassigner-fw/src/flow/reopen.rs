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

//! "Check this backup?": a seed's backup opened again right after its save,
//! on a unit that seals with Argon2id.
//!
//! The save reads the file back and compares it with what was sealed. That
//! cannot see a key made wrong, as one bit of the memory Argon2id fills could
//! make it: the file is whole and opens under no password. So the file is read
//! from the card again, its password typed again and the key made again; what
//! opens has to be the seed in use, whose words were sealed. Its passphrase is
//! in no backup, so there is none to compare.
//!
//! The seed's mark ([`super::backup_check`]) waits for the answer. It clears
//! on LATER, as every save cleared it before, or once the backup opens. Until
//! then it is as it was before the save, so nothing that cuts the check short
//! has a mark to put back.
//!
//! A file goes through the states here. A photo goes through the import's own
//! ([`State::StegoKey`], [`State::StegoReading`], [`State::StegoOpening`]),
//! which end here instead of at LOAD SEED? while [`Flow::reopen`] is on.

use super::backup_check::same_words;
use super::*;
use kassigner_crypto::container::KEY_SIZE;

/// What a backup that does not open is called, whatever stopped it: a wrong
/// password, a changed file, or one that holds another seed.
const NOT_OPENED: Outcome = Outcome::Failed(card::Error::Backup("Wrong password or damaged file"));

/// A saved backup's check, from YES until it ends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Reopen {
    Off,
    /// No try has ended yet: leaving counts as LATER.
    First,
    /// A try failed: leaving keeps the seed's mark as before the save.
    Failed,
}

/// Whether `file` opens under `password` to the words of `held`. What opened
/// wipes itself here, compared where it stands; a frame of its own, so the
/// scrub after it reaches what it leaves.
#[inline(never)]
fn opens_as(
    file: &[u8],
    password: &[u8],
    held: &Mnemonic,
    memory: Option<&mut [Argon2Block]>,
) -> bool {
    match &open_slot(file, password, b"", memory) {
        Ok(Slot::Mnemonic { mnemonic, .. }) => same_words(mnemonic, held),
        _ => false,
    }
}

/// [`opens_as`] for a photo's container, whose hint is wiped here too.
#[inline(never)]
fn photo_opens_as(container: &[u8], key: &[u8; KEY_SIZE], held: &Mnemonic) -> bool {
    let mut hint = [0u8; HINT_MAX];
    let same = match &stego_seal::open_backup_with_key(container, key, &mut hint) {
        Ok((m, _)) => same_words(m, held),
        Err(_) => false,
    };
    wipe::wipe(&mut hint);
    same
}

impl<'b, const N: usize> Flow<'b, N> {
    /// Whether the backup just written is asked about: a seed's, sealed under
    /// a password (a photo's always is), on a unit with Argon2id's memory.
    pub(super) fn asks_reopen(&self) -> bool {
        self.buffers.kdf.is_some()
            && match self.saving {
                Saving::Backup => self.under_password,
                Saving::Stego => true,
                _ => false,
            }
    }

    /// Whether the check is under way.
    pub(super) fn reopening(&self) -> bool {
        self.reopen != Reopen::Off
    }

    /// Check this backup?: YES (left) checks it; LATER (right) and Back go on
    /// as after any save, and Home goes home.
    pub(super) fn on_reopen_ask(
        &mut self,
        event: Event<'_>,
        pressed_at: Option<(u16, u16)>,
    ) -> Option<Command> {
        let Event::Tap { x, y } = event else {
            return None;
        };
        match tapped(pressed_at, (x, y), |x, y| dialog::target(self.scale, x, y))? {
            dialog::Target::Cancel => {
                self.reopen = Reopen::First;
                return self.start_reopen();
            }
            dialog::Target::Nav(Nav::Home) => self.leave_reopen(true, true),
            dialog::Target::Accept | dialog::Target::Nav(_) => self.leave_reopen(true, false),
        }
        None
    }

    /// A try begins: a file is read, then its password asked, as before an
    /// overwrite; a photo's descriptor is asked, then the photo read, as an
    /// import does.
    fn start_reopen(&mut self) -> Option<Command> {
        if self.saving == Saving::Stego {
            self.state = State::StegoKey { page: 0 };
            return None;
        }
        self.state = State::CardBusy(Job::Read);
        Some(Command::Card(Job::Read))
    }

    /// The card's answer to the check's read.
    pub(super) fn reopen_read(&mut self, outcome: Outcome) {
        match outcome {
            Outcome::Read(n) if self.saving == Saving::Stego => {
                self.photo_len = n;
                self.state = State::StegoReading;
            }
            Outcome::Read(n) => {
                self.file_len = n.min(FLOW_FILE);
                self.state = State::ReopenPassword { page: 0 };
            }
            other => self.reopen_failed(other),
        }
    }

    /// The saved file's password, typed once: OK opens the file on the next
    /// tick, with something typed.
    pub(super) fn on_reopen_password(&mut self, event: Event<'_>, page: u8) -> Option<Command> {
        let Event::Tap { x, y } = event else {
            return None;
        };
        match keyboard::target(self.scale, page, self.text_keys(), x, y)? {
            keyboard::Target::Nav(nav) => self.leave_reopen_key(nav),
            keyboard::Target::Chip(_) => {}
            keyboard::Target::Key(keyboard::Key::Ok) if self.typed.is_empty() => {}
            keyboard::Target::Key(keyboard::Key::Ok) => {
                self.first = core::mem::take(&mut self.typed);
                self.state = State::ReopenOpening;
            }
            keyboard::Target::Key(keyboard::Key::Char(c)) => {
                self.typed.insert(c);
            }
            keyboard::Target::Key(keyboard::Key::Space) => {
                self.typed.insert(b' ');
            }
            keyboard::Target::Key(key) => {
                self.edit(key, page, |page| State::ReopenPassword { page })
            }
        }
        None
    }

    /// The tick that makes the key again, in one call, and opens the file.
    pub(super) fn on_reopen_opening(&mut self, event: Event<'_>) -> Option<Command> {
        let Event::Tick { .. } = event else {
            return None;
        };
        let opens = match self.slots.active() {
            Some((_, Slot::Mnemonic { mnemonic, .. })) => opens_as(
                &self.file[..self.file_len],
                self.first.as_bytes(),
                mnemonic,
                self.buffers.kdf.as_deref_mut(),
            ),
            _ => false,
        };
        self.reopened(opens);
        None
    }

    /// Whether the container a photo gave up opens under `key` to the seed in
    /// use.
    pub(super) fn photo_opens(&self, container: &[u8], key: &[u8; KEY_SIZE]) -> bool {
        match self.slots.active() {
            Some((_, Slot::Mnemonic { mnemonic, .. })) => photo_opens_as(container, key, mnemonic),
            _ => false,
        }
    }

    /// A try ended: the saved seed opened, which clears its mark and is said
    /// for [`CHECKED_US`]; or it did not.
    pub(super) fn reopened(&mut self, opens: bool) {
        if !opens {
            return self.reopen_failed(NOT_OPENED);
        }
        self.reopen_over();
        self.mark_backed();
        self.start_timed();
        self.state = State::Reopened;
    }

    /// A try that failed: what it held wiped, and why said, with TRY AGAIN.
    fn reopen_failed(&mut self, why: Outcome) {
        self.reopen_over();
        self.reopen = Reopen::Failed;
        self.state = State::ReopenFailed(why);
    }

    /// Why the backup was not checked: TRY AGAIN (left) starts over from the
    /// card; BACK (right) leaves, the seed's mark as it was before the save.
    pub(super) fn on_reopen_failed(
        &mut self,
        event: Event<'_>,
        pressed_at: Option<(u16, u16)>,
    ) -> Option<Command> {
        let Event::Tap { x, y } = event else {
            return None;
        };
        match tapped(pressed_at, (x, y), |x, y| dialog::target(self.scale, x, y))? {
            dialog::Target::Cancel => return self.start_reopen(),
            dialog::Target::Nav(Nav::Home) => self.leave_reopen(false, true),
            dialog::Target::Accept | dialog::Target::Nav(_) => self.leave_reopen(false, false),
        }
        None
    }

    /// The backup checked: said for its time, then on as after a save.
    pub(super) fn on_reopened(&mut self, event: Event<'_>) -> Option<Command> {
        if let Event::Tick { now_us } = event {
            if now_us.saturating_sub(self.since_us) >= CHECKED_US {
                self.leave_reopen(true, false);
            }
        }
        None
    }

    /// Back or Home from the check's keyboard, a file's or a photo's. Back is
    /// the question again before a first try; after one that failed it is
    /// that try's BACK, since the question's LATER would call the backup good.
    pub(super) fn leave_reopen_key(&mut self, nav: Nav) {
        let first = self.reopen == Reopen::First;
        if first && nav != Nav::Home {
            self.reopen_over();
            self.reopen = Reopen::Off;
            self.state = State::ReopenAsk;
        } else {
            self.leave_reopen(first, nav == Nav::Home);
        }
    }

    /// The check over. `good`, the save stands as it would have with no
    /// question: the mark clears, and a file goes back where its save was
    /// asked from, a photo to BACKUP HIDDEN. Otherwise the mark stays as it
    /// was and a photo goes back to the carriers.
    fn leave_reopen(&mut self, good: bool, home: bool) {
        self.reopen_over();
        self.reopen = Reopen::Off;
        if good {
            self.mark_backed();
        }
        self.state = match self.saving {
            _ if home => State::Home,
            Saving::Stego if good => State::StegoDone,
            Saving::Stego => State::StegoCarrier,
            _ => self.saving_from(),
        };
    }

    /// Everything a try holds, wiped: the password or descriptor, the file or
    /// photo, the payloads, and the stack the derivation ran on.
    fn reopen_over(&mut self) {
        self.typed.clear();
        self.first.clear();
        wipe::wipe(&mut self.file);
        self.file_len = 0;
        self.forget_descriptor();
        self.unhide_over();
    }
}
