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

//! "Check this backup?": a seed's backup opened again after its save, on a
//! unit that seals with Argon2id, and never on one that does not.

use super::*;
use crate::backup_check::child_unchecked;
use crate::stego::{at_overwrite, hide_backup, opening_over, to_unhide, unhide, COLOR};
use crate::stego::{at_preview, descriptor_ok, descriptor_type, export_left_nothing};
use crate::taken_names::{name_a_backup, seal};
use kassigner_fw::flow::CHECKED_US;
use kassigner_fw::touch::OFF_PANEL;
use kassigner_protocol::stego::Carrier;

/// What [`seal`] types.
pub(crate) const PASSWORD: &[u8] = b"Correct-Horse-9";
const DESCRIPTOR: &[u8] = b"Rocky 2024";
const NAME: &[u8; 11] = b"SD0001  KAS";
pub(crate) const PHOTO: &[u8; 11] = b"ROCKY   JPG";

const WRONG: Outcome = Outcome::Failed(card::Error::Backup("Wrong password or damaged file"));

/// Seed Backup, where a file's save goes back to.
pub(crate) const SEED_BACKUP: State = State::Menu {
    menu: MenuId::SeedBackup,
    page: 0,
};

/// A P4's memory: Argon2id's is lent.
pub(crate) fn p4() -> Memory {
    use kassigner_crypto::container::{Argon2Block, ARGON2_BLOCKS};
    let mut m = Memory::new();
    m.kdf = vec![Argon2Block::default(); ARGON2_BLOCKS];
    m
}

fn yes() -> Event<'static> {
    answer(dialog::Target::Cancel)
}
fn later() -> Event<'static> {
    answer(dialog::Target::Accept)
}
/// The same two places on the failure's screen.
fn try_again() -> Event<'static> {
    yes()
}
fn back() -> Event<'static> {
    later()
}

pub(crate) fn tick(f: &mut Flow<'_, 6>, after_us: u64) -> Output {
    let now_us = f.now_us() + after_us;
    f.step(Event::Tick { now_us }, &mut Live)
}

/// Home, with a seed in use whose backup is not checked, or one loaded from
/// outside.
pub(crate) fn at_home(m: &mut Memory, unbacked: bool) -> Flow<'_, 6> {
    if !unbacked {
        return seeded(m);
    }
    let mut f = booted(m, &[]);
    child_unchecked(&mut f);
    f.step(home_button(), &mut Live);
    f
}

/// Its backup sealed under [`PASSWORD`], up to the card's write.
pub(crate) fn to_write(f: &mut Flow<'_, 6>, sd: &mut Sd) {
    name_a_backup(f, sd, b"SD0001", false);
    seal(f);
}

/// The write done and its result shown for its time, and the question after
/// it, if there is one, read.
fn written(f: &mut Flow<'_, 6>, sd: &mut Sd) -> State {
    let done = State::CardDone {
        job: Job::Write,
        outcome: Outcome::Written,
    };
    let out = run_job(f, sd, Job::Write);
    assert_eq!(f.state(), done, "said to be saved, as on every unit");
    assert_eq!(f.saved_text(), "!! Backup Saved !!");
    assert!(matches!(out.screen, Screen::CardDone { .. }));
    first_tick(f);
    tick(f, card_done_us(Job::Write, Outcome::Written) - 1);
    assert_eq!(f.state(), done);
    tick(f, 1);
    read(f);
    f.state()
}

/// A file's backup saved, at the question.
pub(crate) fn at_question(f: &mut Flow<'_, 6>, sd: &mut Sd) {
    to_write(f, sd);
    assert_eq!(written(f, sd), State::ReopenAsk);
}

/// YES or TRY AGAIN, the file read, `password` typed and OK, up to the tick
/// that opens it.
pub(crate) fn to_opening(f: &mut Flow<'_, 6>, sd: &mut Sd, password: &[u8]) {
    let out = f.touch(yes());
    assert_eq!(out.command, Some(Command::Card(Job::Read)));
    run_job(f, sd, Job::Read);
    typed_in(f, password);
}

/// [`to_opening`] from the password's keyboard.
fn typed_in(f: &mut Flow<'_, 6>, password: &[u8]) {
    assert_eq!(f.state(), State::ReopenPassword { page: 0 });
    assert_eq!(f.typed().0, "", "nothing kept from the save");
    type_on(f, password);
    let used = password.len() as u8;
    let count = keyboard::Note::Count { used, of: 64 };
    assert_eq!(f.keyboard_note(), Some(count), "how much was typed");
    let out = press(f, keyboard::Key::Ok);
    assert_eq!(f.state(), State::ReopenOpening);
    assert!(matches!(out.screen, Screen::RestoreOpening { .. }));
    assert!(f.kdf_wait(), "it says to wait");
}

/// Every place a try holds something, but the seed's slot, is clean.
fn nothing_held(f: &mut Flow<'_, 6>, what: &str) {
    assert_eq!((f.typed().0, f.descriptor(), f.hint()), ("", "", ""));
    assert!(
        f.card_request().file.iter().all(|&b| b == 0),
        "{what}: the file"
    );
}

/// BACKUP CHECKED for its time, then where a save rests.
fn checked(f: &mut Flow<'_, 6>, out: Output, rests: State) {
    assert_eq!(f.state(), State::Reopened);
    assert_eq!(out.screen, Screen::BackupChecked);
    assert!(in_use_backed(f), "opened: a backup");
    nothing_held(f, "opened");
    first_tick(f);
    tick(f, CHECKED_US - 1);
    assert_eq!(f.state(), State::Reopened);
    tick(f, 1);
    assert_eq!(f.state(), rests);
    assert!(in_use_backed(f));
}

/// `file` as a P4 whose Argon2id made one bit of the key wrong would seal it:
/// the same header, nonce and words, the key made from [`PASSWORD`] with
/// `bit` changed.
fn one_bit_wrong(file: &[u8], bit: usize) -> Vec<u8> {
    use aes_gcm::aead::{AeadInOut, KeyInit};
    use aes_gcm::{Aes256Gcm, Nonce};
    use kassigner_crypto::container::{derive_key, open_with_key, Argon2Block, KdfParams};
    use kassigner_crypto::container::{ARGON2_BLOCKS, KEY_SIZE};
    use kassigner_protocol::container::{parse, Kdf};
    let c = parse(file).unwrap();
    assert_eq!(c.kdf, Kdf::Argon2id);
    let mut memory = vec![Argon2Block::default(); ARGON2_BLOCKS];
    let params = KdfParams::of(&c).unwrap();
    let mut key: [u8; KEY_SIZE] =
        *derive_key(params, PASSWORD, c.purpose, Some(&mut memory)).unwrap();
    let mut plain = vec![0u8; c.len];
    open_with_key(&c, &key, &mut plain).unwrap();
    key[bit / 8] ^= 1 << (bit % 8);
    let nonce = Nonce::from(*c.nonce);
    let tag = Aes256Gcm::new(&key.into())
        .encrypt_inout_detached(&nonce, c.aad, plain.as_mut_slice().into())
        .unwrap();
    [c.aad, c.nonce, &plain, &tag].concat()
}

/// **A saved backup opens again.** The question follows "!! Backup Saved !!",
/// the mark as it was. YES reads the file from the card, asks its password
/// and opens it: said, the mark clears, and it goes on as after a save. No
/// slot is filled.
#[test]
fn a_saved_backup_is_checked_by_opening_it() {
    let mut sd = card_with(&[]);
    let mut m = p4();
    {
        let mut f = at_home(&mut m, true);
        let seeds = f.seed_count();
        at_question(&mut f, &mut sd);
        assert!(!in_use_backed(&f), "not until it is answered");
        let out = first_tick(&mut f);
        assert_eq!(out.screen, Screen::ReopenAsk { photo: false });

        // OK with nothing typed does nothing.
        let out = f.touch(yes());
        assert_eq!(out.command, Some(Command::Card(Job::Read)));
        assert_eq!(&f.card_request().name, NAME);
        run_job(&mut f, &mut sd, Job::Read);
        press(&mut f, keyboard::Key::Ok);
        typed_in(&mut f, PASSWORD);
        let out = tick(&mut f, 1);
        checked(&mut f, out, SEED_BACKUP);
        assert_eq!(f.seed_count(), seeds, "nothing loaded");
    }
    export_left_nothing(&m);
}

/// **A save asked from SEED EXPORTED goes back there**, by LATER and after a
/// good check, as it did.
#[test]
fn a_save_from_seed_exported_goes_back_there() {
    let exported = State::SeedDone {
        plain: false,
        compact: true,
    };
    for check in [false, true] {
        let mut sd = card_with(&[]);
        let mut m = p4();
        let mut f = at_home(&mut m, false);
        f.step(card(2), &mut Live);
        f.step(item(&menu::TOOLS, 1), &mut Live);
        use kassigner_fw::ui::backup::{zone, Target};
        f.step(tap_in(zone(SCALE, Target::Export).unwrap()), &mut Live);
        f.step(item(&menu::EXPORT, 0), &mut Live);
        f.step(item(&menu::SEED_BACKUP, 1), &mut Live);
        f.step(item(&menu::QR_EXPORT, 0), &mut Live);
        assert_eq!(f.state(), State::SeedQr { compact: true });
        f.touch(Event::Tap { x: 160, y: 120 });
        f.touch(back_button());
        assert_eq!(f.state(), exported);
        f.touch(answer(dialog::Target::Cancel));
        f.step(tap_in(zone(SCALE, Target::Understand).unwrap()), &mut Live);
        run_job(&mut f, &mut sd, Job::NextName);
        press(&mut f, keyboard::Key::Ok);
        run_job(&mut f, &mut sd, Job::Exists);
        seal(&mut f);
        assert_eq!(written(&mut f, &mut sd), State::ReopenAsk);
        if check {
            to_opening(&mut f, &mut sd, PASSWORD);
            let out = tick(&mut f, 1);
            checked(&mut f, out, exported);
        } else {
            f.touch(later());
            assert_eq!(f.state(), exported);
        }
    }
}

/// **LATER goes on as a save did before the question**: the mark clears.
/// So do Back and Home.
#[test]
fn later_goes_on_as_after_any_save() {
    for (tap, rests) in [
        (later(), SEED_BACKUP),
        (back_button(), SEED_BACKUP),
        (home_button(), State::Home),
    ] {
        let mut sd = card_with(&[]);
        let mut m = p4();
        let mut f = at_home(&mut m, true);
        at_question(&mut f, &mut sd);
        let out = f.touch(tap);
        assert_eq!((f.state(), out.command), (rests, None));
        assert!(in_use_backed(&f));
    }
}

/// **A file sealed under a key with one bit wrong is saved and does not pass
/// the check.** The card holds what was sealed, so the save says it is saved.
/// With its own password it does not open: said, and BACK leaves the seed as
/// it was before the save, NO BACKUP if it had none. TRY AGAIN fails too.
#[test]
fn a_key_one_bit_wrong_does_not_pass() {
    for (unbacked, bit) in [(true, 0), (false, 255)] {
        let mut sd = card_with(&[]);
        let mut m = p4();
        let mut f = at_home(&mut m, unbacked);
        to_write(&mut f, &mut sd);
        let request = f.card_request();
        let bad = one_bit_wrong(&request.file[..request.len], bit);
        assert_eq!(bad.len(), request.len);
        assert_ne!(bad, request.file[..bad.len()]);
        request.file[..bad.len()].copy_from_slice(&bad);
        assert_eq!(written(&mut f, &mut sd), State::ReopenAsk);
        assert_eq!(on_card(&mut sd, NAME), bad, "saved, as the card says");

        for _ in 0..2 {
            to_opening(&mut f, &mut sd, PASSWORD);
            let out = tick(&mut f, 1);
            assert_eq!(out.screen, Screen::ReopenFailed(WRONG));
            assert_eq!(in_use_backed(&f), !unbacked);
            nothing_held(&mut f, "not opened");
        }
        f.touch(back());
        assert_eq!(f.state(), SEED_BACKUP);
        assert_eq!(in_use_backed(&f), !unbacked, "as before the save");
        // Home from there is not a way to clear it.
        f.step(home_button(), &mut Live);
        assert_eq!(in_use_backed(&f), !unbacked);
    }
}

/// **A wrong password, then the right one**: the file is read again and
/// opens, and the seed is backed up.
#[test]
fn a_wrong_password_then_the_right_one() {
    let mut sd = card_with(&[]);
    let mut m = p4();
    let mut f = at_home(&mut m, true);
    at_question(&mut f, &mut sd);
    to_opening(&mut f, &mut sd, b"Correct-Horse-8");
    let out = tick(&mut f, 1);
    assert_eq!(out.screen, Screen::ReopenFailed(WRONG));
    assert!(!in_use_backed(&f));
    nothing_held(&mut f, "a wrong password");
    to_opening(&mut f, &mut sd, PASSWORD);
    let out = tick(&mut f, 1);
    checked(&mut f, out, SEED_BACKUP);
}

/// **A file that opens to another seed is not the backup saved**, though its
/// password and its tag are good. Nor is one cut short, or no backup at all.
#[test]
fn only_the_saved_seed_passes() {
    use kassigner_crypto::backup::{seal_slot, FILE_MAX};
    use kassigner_crypto::container::SealKdf;
    let other = Slot::mnemonic(bip39::from_entropy(&[9; 16]).unwrap(), b"").unwrap();
    let mut file = [0u8; FILE_MAX];
    let kdf = SealKdf::Pbkdf2Sha256;
    let n = seal_slot(&other, PASSWORD, &[5; 16], &[6; 12], kdf, &mut file).unwrap();
    for bad in [&file[..n], &file[..n - 1], b"not a backup"] {
        let mut sd = card_with(&[]);
        let mut m = p4();
        let mut f = at_home(&mut m, true);
        at_question(&mut f, &mut sd);
        let mut changed = card_with(&[(NAME, bad)]);
        to_opening(&mut f, &mut changed, PASSWORD);
        let out = tick(&mut f, 1);
        assert_eq!(out.screen, Screen::ReopenFailed(WRONG), "{}", bad.len());
        assert!(!in_use_backed(&f));
        assert_eq!(f.fingerprint(), f.seed(1).map(|s| s.fingerprint));
    }
}

/// **A card error is said as such, and can be tried again**: no card, a read
/// that fails, and one that stops halfway. The first try's password then
/// opens it.
#[test]
fn a_card_error_is_said_and_tried_again() {
    use kassigner_fat32::block::Error as Block;
    use kassigner_fw::ui::sd_card::why;
    let io = Outcome::Failed(card::Error::Device(Block::Io));
    for (outcome, says) in [(Outcome::Absent, "No SD card"), (io, "Card error")] {
        let mut sd = card_with(&[]);
        let mut m = p4();
        let mut f = at_home(&mut m, true);
        at_question(&mut f, &mut sd);
        f.touch(yes());
        // What the read left before it stopped.
        f.card_request().file.fill(0xA5);
        let out = f.step(Event::Card(outcome), &mut Live);
        assert_eq!(out.screen, Screen::ReopenFailed(outcome));
        assert_eq!(why(outcome), says);
        nothing_held(&mut f, says);
        assert!(!in_use_backed(&f), "{says}");
        to_opening(&mut f, &mut sd, PASSWORD);
        let out = tick(&mut f, 1);
        checked(&mut f, out, SEED_BACKUP);
    }
    // BACK after it leaves the seed as it was.
    let mut sd = card_with(&[]);
    let mut m = p4();
    let mut f = at_home(&mut m, true);
    at_question(&mut f, &mut sd);
    f.touch(yes());
    f.step(Event::Card(Outcome::Absent), &mut Live);
    f.touch(back());
    assert_eq!(f.state(), SEED_BACKUP);
    assert!(!in_use_backed(&f));
}

/// **Back and Home from the password's keyboard**, what was typed wiped.
/// Before a first try Back is the question again, and Home is as LATER. After
/// one that failed, either leaves the seed as it was before the save: the
/// question's LATER would call a backup good that did not open.
#[test]
fn leaving_the_password_never_calls_a_failed_backup_good() {
    for (failed, tap, rests, backed) in [
        (false, back_button(), State::ReopenAsk, false),
        (false, home_button(), State::Home, true),
        (true, back_button(), SEED_BACKUP, false),
        (true, home_button(), State::Home, false),
    ] {
        let mut sd = card_with(&[]);
        let mut m = p4();
        let mut f = at_home(&mut m, true);
        at_question(&mut f, &mut sd);
        f.touch(yes());
        if failed {
            f.step(Event::Card(Outcome::Absent), &mut Live);
            f.touch(try_again());
        }
        run_job(&mut f, &mut sd, Job::Read);
        type_on(&mut f, b"Corr");
        f.touch(tap);
        assert_eq!(f.state(), rests, "{failed}");
        assert_eq!(in_use_backed(&f), backed, "{failed}, {rests:?}");
        nothing_held(&mut f, "left");
        if rests == State::ReopenAsk {
            read(&mut f);
            f.touch(later());
            assert!(in_use_backed(&f));
            assert_eq!(f.state(), SEED_BACKUP);
        }
    }
    // Home from the failure's own screen.
    let mut sd = card_with(&[]);
    let mut m = p4();
    let mut f = at_home(&mut m, true);
    at_question(&mut f, &mut sd);
    f.touch(yes());
    f.step(Event::Card(Outcome::Absent), &mut Live);
    f.touch(home_button());
    assert_eq!(f.state(), State::Home);
    assert!(!in_use_backed(&f));
}

/// From Home, the card's one backup restored, as far as its passphrase: a read
/// that a check still on would take.
fn restored(f: &mut Flow<'_, 6>, sd: &mut Sd) {
    use kassigner_fw::ui::backup::{pick_zone, zone, Pick, Target};
    f.step(card(2), &mut Live);
    f.step(item(&menu::TOOLS, 1), &mut Live);
    f.step(tap_in(zone(SCALE, Target::Import).unwrap()), &mut Live);
    f.step(item(&menu::IMPORT, 0), &mut Live);
    f.step(item(&menu::IMPORT_SD, 0), &mut Live);
    run_job(f, sd, Job::List);
    let row = pick_zone(SCALE, 1, 0, Pick::Row(0)).unwrap();
    f.step(tap_in(row), &mut Live);
    restore_type(f, PASSWORD);
    restore_ok(f);
    run_job(f, sd, Job::Read);
    assert!(matches!(f.state(), State::RestoreOpening { .. }));
    tick(f, 1);
    assert_eq!(f.state(), State::Passphrase { page: 0 });
}

/// **A check left halfway changes nothing after it**: a restore from the card
/// loads its seed, and an import from a photo asks to load.
#[test]
fn a_check_that_ended_does_not_touch_the_next_read() {
    for end in [later(), home_button()] {
        let mut sd = card_with(&[]);
        let mut m = p4();
        let mut f = at_home(&mut m, false);
        at_question(&mut f, &mut sd);
        f.touch(yes());
        f.step(Event::Card(Outcome::Absent), &mut Live);
        f.touch(end);
        f.step(home_button(), &mut Live);
        restored(&mut f, &mut sd);
    }
}

/// **What the card listed before does not change where the file is read.** The
/// transactions, descriptors, cards or photos listed first, each read into a
/// buffer of its own, and then the backup saved and checked.
#[test]
fn a_list_opened_before_does_not_take_the_file() {
    use kassigner_fw::ui::backup::{zone, Target};
    for (menu, row, job) in [
        (Some(&menu::IMPORT_SD), 1, Job::ListText),
        (Some(&menu::IMPORT_SD), 4, Job::ListGroups),
        (Some(&menu::IMPORT_SD), 5, Job::ListCards),
        (None, 1, Job::ListPhotos),
    ] {
        let mut sd = card_with(&[]);
        let mut m = p4();
        let mut f = at_home(&mut m, true);
        f.step(card(2), &mut Live);
        f.step(item(&menu::TOOLS, 1), &mut Live);
        f.step(tap_in(zone(SCALE, Target::Import).unwrap()), &mut Live);
        let out = match menu {
            Some(sd_menu) => {
                f.step(item(&menu::IMPORT, 0), &mut Live);
                if row >= 4 {
                    let down = menu::Target::Nav(Nav::PageDown);
                    let down = menu::zone(SCALE, sd_menu, 0, down).unwrap();
                    f.step(tap_in(down), &mut Live);
                }
                f.step(item(sd_menu, row), &mut Live)
            }
            None => f.step(item(&menu::IMPORT, row), &mut Live),
        };
        assert_eq!(out.command, Some(Command::Card(job)));
        run_job(&mut f, &mut sd, job);
        first_tick(&mut f);
        tick(&mut f, ERROR_US);
        f.step(home_button(), &mut Live);

        at_question(&mut f, &mut sd);
        to_opening(&mut f, &mut sd, PASSWORD);
        let out = tick(&mut f, 1);
        assert_eq!(out.screen, Screen::BackupChecked, "after {job:?}");
    }
}

/// **An S3 never asks**, for a file or a photo: "!! Backup Saved !!" or BACKUP
/// HIDDEN, the mark clear at the write, and back where each always went.
#[test]
fn an_s3_never_asks() {
    let mut sd = card_with(&[]);
    let mut m = Memory::new();
    let mut f = at_home(&mut m, true);
    to_write(&mut f, &mut sd);
    assert!(!in_use_backed(&f));
    f.step(Event::Tick { now_us: f.now_us() }, &mut Live);
    let outcome = card::run(Job::Write, Kind::SdV2High, &mut sd, &mut f.card_request());
    f.step(Event::Card(outcome), &mut Live);
    assert!(in_use_backed(&f), "at the write");
    first_tick(&mut f);
    tick(&mut f, card_done_us(Job::Write, Outcome::Written));
    assert_eq!(f.state(), SEED_BACKUP);

    for which in 0..3 {
        let mut sd = card_with(&[(PHOTO, COLOR)]);
        let mut m = Memory::new();
        let mut f = at_home(&mut m, true);
        let out = hidden(&mut f, &mut sd, which);
        assert_eq!(out.screen, Screen::StegoDone);
        assert!(in_use_backed(&f), "at the write");
        f.touch(answer(dialog::Target::Cancel));
        let export = MenuId::Export;
        assert_eq!(
            f.state(),
            State::Menu {
                menu: export,
                page: 0
            }
        );
    }
}

/// **A P4 does not ask about a backup with no password, nor about another
/// file**: a kpub sealed under one. One with a password saved before does not
/// count.
#[test]
fn a_p4_asks_only_about_a_seed_under_a_password() {
    let mut sd = card_with(&[]);
    let mut m = p4();
    let mut f = at_home(&mut m, true);
    at_question(&mut f, &mut sd);
    f.touch(later());
    f.step(home_button(), &mut Live);

    name_a_backup(&mut f, &mut sd, b"SD0002", false);
    assert_eq!(f.state(), State::KpubEncrypt);
    read(&mut f);
    f.touch(answer(dialog::Target::Accept));
    f.touch(answer(dialog::Target::Accept));
    let (x, y) = point(answer(dialog::Target::Accept));
    f.step(Event::Press { x, y }, &mut Live);
    tick(&mut f, HOLD_US);
    assert_eq!(f.state(), State::BackupSealing { done: 0 });
    while matches!(f.state(), State::BackupSealing { .. }) {
        tick(&mut f, 1);
    }
    f.step(Event::Tap { x, y }, &mut Live);
    assert_eq!(written(&mut f, &mut sd), SEED_BACKUP, "no password");
    assert!(in_use_backed(&f));

    let mut sd = card_with(&[]);
    let mut m = p4();
    let mut f = at_home(&mut m, false);
    at_question(&mut f, &mut sd);
    f.touch(later());
    watch_only(&mut f, 0);
    use kassigner_fw::ui::kpub;
    let wallet = tap_in(kpub::zone(SCALE, kpub::Target::Wallet).unwrap());
    f.step(wallet, &mut Live);
    f.step(Event::Tap { x: 160, y: 120 }, &mut Live);
    assert_eq!(f.state(), State::KpubExported);
    f.touch(answer(dialog::Target::Cancel));
    run_job(&mut f, &mut sd, Job::NextName);
    press(&mut f, keyboard::Key::Ok);
    run_job(&mut f, &mut sd, Job::Exists);
    seal(&mut f);
    run_job(&mut f, &mut sd, Job::Write);
    assert_eq!(f.saved_text(), "!! kpub Saved !!");
    first_tick(&mut f);
    tick(&mut f, card_done_us(Job::Write, Outcome::Written));
    let menu = MenuId::WatchOnly;
    assert_eq!(f.state(), State::Menu { menu, page: 0 });
}

/// A write that fails is not asked about: it says so, as before.
#[test]
fn a_failed_save_is_not_asked_about() {
    let mut sd = card_with(&[]);
    let mut m = p4();
    let mut f = at_home(&mut m, true);
    to_write(&mut f, &mut sd);
    let failed = Outcome::Failed(card::Error::Data);
    f.step(Event::Card(failed), &mut Live);
    first_tick(&mut f);
    tick(&mut f, card_done_us(Job::Write, failed));
    assert_eq!(f.state(), SEED_BACKUP);
    assert!(!in_use_backed(&f));
}

// ── A backup in a photo ─────────────────────────────────────────────────────

/// The seed in use hidden in [`PHOTO`] by carrier `which`, under
/// [`DESCRIPTOR`], with no hint, and what comes after it read.
fn hidden(f: &mut Flow<'_, 6>, sd: &mut Sd, which: usize) -> Output {
    at_preview(f, sd, which, DESCRIPTOR);
    f.touch(answer(dialog::Target::Accept));
    f.touch(answer(dialog::Target::Cancel));
    let out = hide_backup(f, sd);
    read(f);
    out
}

/// YES or TRY AGAIN, `descriptor` typed, the photo read and every tick.
pub(crate) fn opened_photo(f: &mut Flow<'_, 6>, sd: &mut Sd, descriptor: &[u8]) -> Output {
    let out = f.touch(yes());
    assert_eq!(
        (f.state(), out.command),
        (State::StegoKey { page: 0 }, None)
    );
    assert_eq!(f.descriptor(), "", "nothing kept from the save");
    descriptor_type(f, descriptor);
    let out = descriptor_ok(f);
    assert_eq!(out.command, Some(Command::Card(Job::Read)));
    assert_eq!(&f.card_request().name, PHOTO);
    let out = run_job(f, sd, Job::Read);
    assert_eq!(out.screen, Screen::StegoReading);
    opening_over(f)
}

/// **A backup hidden in a photo is checked the same way**, by each carrier: a
/// wrong descriptor, then the right one. It goes on to BACKUP HIDDEN, and
/// BACK after a failure to the carriers, the seed as it was.
#[test]
fn a_backup_in_a_photo_is_checked_by_opening_it() {
    for (which, carrier) in Carrier::ALL.iter().enumerate() {
        let mut sd = card_with(&[(PHOTO, COLOR)]);
        let mut m = p4();
        {
            let mut f = at_home(&mut m, true);
            let seeds = f.seed_count();
            let out = hidden(&mut f, &mut sd, which);
            assert_eq!(out.screen, Screen::ReopenAsk { photo: true });
            assert!(!in_use_backed(&f), "not until it is answered");

            let out = opened_photo(&mut f, &mut sd, b"Rocky 2023");
            assert_eq!(out.screen, Screen::ReopenFailed(WRONG), "{carrier:?}");
            nothing_held(&mut f, "a wrong descriptor");
            assert!(!in_use_backed(&f));
            let out = opened_photo(&mut f, &mut sd, DESCRIPTOR);
            checked(&mut f, out, State::StegoDone);
            assert_eq!(f.carrier(), *carrier, "BACKUP HIDDEN says where");
            assert_eq!(f.seed_count(), seeds, "nothing loaded");
            // MORE hides another, from the photos again.
            f.touch(answer(dialog::Target::Accept));
            assert_eq!(f.state(), State::StegoCarrier);
        }
        export_left_nothing(&m);
    }
}

/// **A backup hidden with a hint is checked too**, and the hint is not kept.
#[test]
fn a_photo_with_a_hint_is_checked_too() {
    use kassigner_fw::ui::stego::{hint_zone, HintTarget};
    for which in 0..3 {
        let mut sd = card_with(&[(PHOTO, COLOR)]);
        let mut m = p4();
        {
            let mut f = at_home(&mut m, true);
            at_preview(&mut f, &mut sd, which, DESCRIPTOR);
            f.touch(answer(dialog::Target::Accept));
            f.touch(answer(dialog::Target::Accept));
            let preset = hint_zone(SCALE, HintTarget::Row(1)).unwrap();
            f.step(tap_in(preset), &mut Live);
            assert_ne!(f.hint(), "");
            hide_backup(&mut f, &mut sd);
            read(&mut f);
            let out = opened_photo(&mut f, &mut sd, DESCRIPTOR);
            checked(&mut f, out, State::StegoDone);
        }
        export_left_nothing(&m);
    }
}

/// **LATER goes to BACKUP HIDDEN with the mark clear, and BACK after a failure
/// to the carriers with it as it was.** Home after each.
#[test]
fn leaving_a_photo_s_check_keeps_the_mark_right() {
    for (failed, tap, rests, backed) in [
        (false, later(), State::StegoDone, true),
        (false, home_button(), State::Home, true),
        (true, back(), State::StegoCarrier, false),
        (true, home_button(), State::Home, false),
    ] {
        let mut sd = card_with(&[(PHOTO, COLOR)]);
        let mut m = p4();
        {
            let mut f = at_home(&mut m, true);
            hidden(&mut f, &mut sd, 1);
            if failed {
                f.touch(yes());
                descriptor_type(&mut f, DESCRIPTOR);
                descriptor_ok(&mut f);
                f.card_request().file[..900].fill(0xA5);
                let out = f.step(Event::Card(Outcome::Absent), &mut Live);
                assert_eq!(out.screen, Screen::ReopenFailed(Outcome::Absent));
                nothing_held(&mut f, "no card");
            }
            f.touch(tap);
            assert_eq!((f.state(), in_use_backed(&f)), (rests, backed));
        }
        export_left_nothing(&m);
    }
    // The descriptor's keyboard, before and after a failure.
    for (failed, tap, rests, backed) in [
        (false, back_button(), State::ReopenAsk, false),
        (false, home_button(), State::Home, true),
        (true, back_button(), State::StegoCarrier, false),
        (true, home_button(), State::Home, false),
    ] {
        let mut sd = card_with(&[(PHOTO, COLOR)]);
        let mut m = p4();
        let mut f = at_home(&mut m, true);
        hidden(&mut f, &mut sd, 1);
        f.touch(yes());
        if failed {
            descriptor_type(&mut f, DESCRIPTOR);
            descriptor_ok(&mut f);
            f.step(Event::Card(Outcome::Absent), &mut Live);
            f.touch(try_again());
        }
        descriptor_type(&mut f, b"Roc");
        f.touch(tap);
        assert_eq!((f.state(), in_use_backed(&f)), (rests, backed), "{failed}");
        assert_eq!(f.descriptor(), "");
    }
}

/// **The backup has to open where it was hidden.** The photo already holds a
/// good backup of the same seed under the same descriptor, in the other
/// carrier, and the new one never reached the card: an import would open the
/// old one, and the check does not. Hidden in both, both have to be there.
#[test]
fn a_photo_s_other_backup_does_not_stand_in() {
    let hide_in = |which: usize| {
        let mut sd = card_with(&[(PHOTO, COLOR)]);
        let mut m = Memory::new();
        let mut f = at_home(&mut m, true);
        hidden(&mut f, &mut sd, which);
        on_card(&mut sd, PHOTO)
    };
    let holds = [hide_in(0), hide_in(1), hide_in(2)];
    for (which, carrier) in Carrier::ALL.iter().enumerate() {
        for (held, photo) in Carrier::ALL.iter().zip(&holds) {
            let mut sd = card_with(&[(PHOTO, COLOR)]);
            let mut m = p4();
            let mut f = at_home(&mut m, true);
            hidden(&mut f, &mut sd, which);
            let mut other = card_with(&[(PHOTO, photo)]);
            let out = opened_photo(&mut f, &mut other, DESCRIPTOR);
            let good = held == carrier || *held == Carrier::Both;
            assert_eq!(
                out.screen == Screen::BackupChecked,
                good,
                "{carrier:?} from {held:?}"
            );
            assert_eq!(in_use_backed(&f), good, "{carrier:?} from {held:?}");
            if !good {
                assert_eq!(out.screen, Screen::ReopenFailed(WRONG));
                nothing_held(&mut f, "nothing to open");
            }
        }
    }
}

/// **A photo's check that ended does not touch the next photo**, however it
/// ended: an import asks LOAD SEED?, and an overwrite its old descriptor.
#[test]
fn a_photo_s_check_that_ended_does_not_touch_the_next_one() {
    for (failed, tap) in [
        (false, home_button()),
        (true, back()),
        (true, home_button()),
    ] {
        let mut sd = card_with(&[(PHOTO, COLOR)]);
        let mut m = p4();
        let mut f = at_home(&mut m, true);
        hidden(&mut f, &mut sd, 0);
        let typed: &[u8] = if failed { b"Rocky 2023" } else { DESCRIPTOR };
        let out = opened_photo(&mut f, &mut sd, typed);
        assert_eq!(out.screen == Screen::BackupChecked, !failed);
        if !failed {
            checked(&mut f, out, State::StegoDone);
        }
        f.touch(tap);
        f.step(home_button(), &mut Live);
        to_unhide(&mut f, &mut sd, PHOTO);
        f.step(item(&menu::DESCRIPTOR_SOURCE, 0), &mut Live);
        descriptor_type(&mut f, DESCRIPTOR);
        let out = unhide(&mut f, &mut sd);
        assert!(matches!(out.screen, Screen::StegoFound { .. }), "import");
        f.step(home_button(), &mut Live);
        f.touch(home_button());

        // Its own descriptor lets it be written over, and no more.
        at_overwrite(&mut f, &mut sd, 0);
        read(&mut f);
        f.touch(answer(dialog::Target::Accept));
        descriptor_type(&mut f, DESCRIPTOR);
        descriptor_ok(&mut f);
        opening_over(&mut f);
        let menu = MenuId::StegoSource;
        assert_eq!(f.state(), State::Menu { menu, page: 0 }, "overwrite");
    }
}

/// **A photo with another seed's backup, or that is no photo, does not
/// pass.**
#[test]
fn a_photo_with_another_seed_does_not_pass() {
    let mut sd = card_with(&[(PHOTO, COLOR)]);
    {
        let mut m = Memory::new();
        let mut f = at_home(&mut m, false);
        hidden(&mut f, &mut sd, 2);
    }
    let another = on_card(&mut sd, PHOTO);
    for bad in [&another[..], b"not a photo"] {
        for which in 0..3 {
            let mut sd = card_with(&[(PHOTO, COLOR)]);
            let mut m = p4();
            {
                let mut f = at_home(&mut m, true);
                hidden(&mut f, &mut sd, which);
                let mut changed = card_with(&[(PHOTO, bad)]);
                let out = opened_photo(&mut f, &mut changed, DESCRIPTOR);
                assert_eq!(out.screen, Screen::ReopenFailed(WRONG));
                assert!(!in_use_backed(&f));
                nothing_held(&mut f, "another seed");
            }
            export_left_nothing(&m);
        }
    }
}

// ── What cuts a check short ─────────────────────────────────────────────────

/// Each screen of a check that waits for a finger, by name.
const WAITS: [&str; 6] = [
    "the question",
    "the password",
    "a failure",
    "a photo's question",
    "a photo's descriptor",
    "a photo's failure",
];

/// A flow brought to wait `i` of [`WAITS`].
fn waiting(f: &mut Flow<'_, 6>, i: usize) {
    if i < 3 {
        let mut sd = card_with(&[]);
        at_question(f, &mut sd);
        if i > 0 {
            f.touch(yes());
            run_job(f, &mut sd, Job::Read);
            type_on(f, PASSWORD);
        }
        if i == 2 {
            press(f, keyboard::Key::Ok);
            f.card_request().file[60] ^= 1;
            tick(f, 1);
            assert_eq!(f.state(), State::ReopenFailed(WRONG));
        }
        return;
    }
    let mut sd = card_with(&[(PHOTO, COLOR)]);
    hidden(f, &mut sd, 1);
    if i > 3 {
        f.touch(yes());
        descriptor_type(f, DESCRIPTOR);
    }
    if i == 5 {
        descriptor_ok(f);
        f.step(Event::Card(Outcome::Absent), &mut Live);
    }
}

/// **The idle wipe takes a check wherever it waits**: the seed, what was
/// typed and what was read. A key being made finishes first, and its result
/// is wiped with the rest.
#[test]
fn the_idle_wipe_takes_a_check_left_waiting() {
    for (i, what) in WAITS.iter().enumerate() {
        let mut m = p4();
        {
            let mut f = at_home(&mut m, true);
            waiting(&mut f, i);
            // [`hide_backup`] starts its clock again.
            tick(&mut f, IDLE_WIPE_US + HOME_US);
            assert_eq!(f.state(), State::Home, "{what}");
            assert!(f.wiped().is_some(), "{what}");
            assert_eq!(f.seed_count(), 0, "{what}");
            assert!(!f.holds_secret(), "{what}");
            nothing_held(&mut f, what);
        }
        export_left_nothing(&m);
    }

    // Wiped with a try under way, the check is off: a restore is a restore.
    let mut sd = card_with(&[]);
    let mut m = p4();
    let mut f = at_home(&mut m, true);
    at_question(&mut f, &mut sd);
    f.touch(yes());
    run_job(&mut f, &mut sd, Job::Read);
    tick(&mut f, IDLE_WIPE_US);
    assert_eq!((f.state(), f.seed_count()), (State::Home, 0));
    restored(&mut f, &mut sd);

    let mut sd = card_with(&[]);
    let mut m = p4();
    let mut f = at_home(&mut m, true);
    at_question(&mut f, &mut sd);
    to_opening(&mut f, &mut sd, PASSWORD);
    let out = tick(&mut f, IDLE_WIPE_US);
    assert_eq!(out.screen, Screen::BackupChecked, "the key is made whole");
    tick(&mut f, 1);
    assert_eq!((f.state(), f.seed_count()), (State::Home, 0));
}

/// **A touch the panel lost answers nothing**: down on YES, LATER, TRY AGAIN,
/// BACK or a key, then no longer read. A lift elsewhere answers nothing
/// either.
#[test]
fn a_lost_touch_answers_nothing() {
    for (i, what) in WAITS.iter().enumerate() {
        let mut m = p4();
        let mut f = at_home(&mut m, true);
        waiting(&mut f, i);
        let before = f.state();
        for at in [yes(), later()] {
            let (x, y) = point(at);
            f.step(Event::Press { x, y }, &mut Live);
            let (x, y) = OFF_PANEL;
            let out = f.step(Event::Drag { x, y }, &mut Live);
            assert_eq!((f.state(), out.command), (before, None), "{what}");
            let out = tick(&mut f, 1_000);
            assert_eq!((f.state(), out.command), (before, None), "{what}");
            assert!(!in_use_backed(&f), "{what}");
        }
        if ![1, 4].contains(&i) {
            slide(&mut f, point(yes()), point(later()));
            slide(&mut f, point(later()), point(yes()));
            assert_eq!(f.state(), before, "{what}");
        }
    }
}
