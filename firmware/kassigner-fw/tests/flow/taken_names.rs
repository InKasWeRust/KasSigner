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

//! A save knows whether the person agreed to write over a file.

use super::*;

/// From the home grid, with a seed in use: Backup to SD named `name`, the
/// card's answer to whether it is taken being `taken`, up to ENCRYPT FILE?
/// or OVERWRITE?.
pub(crate) fn name_a_backup(f: &mut Flow<'_, 6>, sd: &mut Sd, name: &[u8], taken: bool) {
    use kassigner_fw::ui::backup;
    f.step(card(2), &mut Live);
    f.step(item(&menu::TOOLS, 1), &mut Live);
    let export = backup::zone(SCALE, backup::Target::Export).unwrap();
    f.step(tap_in(export), &mut Live);
    f.step(item(&menu::EXPORT, 0), &mut Live);
    f.step(item(&menu::SEED_BACKUP, 2), &mut Live);
    let understand = backup::zone(SCALE, backup::Target::Understand).unwrap();
    f.step(tap_in(understand), &mut Live);
    run_job(f, sd, Job::NextName);
    for _ in 0..f.typed().0.len() {
        press(f, keyboard::Key::Delete);
    }
    type_on(f, name);
    assert_eq!(
        press(f, keyboard::Key::Ok).command,
        Some(Command::Card(Job::Exists))
    );
    f.step(Event::Card(Outcome::Exists(taken)), &mut Live);
}

/// From ENCRYPT FILE?: Yes, a password, sealed, up to the card's write.
pub(crate) fn seal(f: &mut Flow<'_, 6>) {
    encrypt_yes(f);
    for _ in 0..2 {
        type_on(f, b"Correct-Horse-9");
        press(f, keyboard::Key::Ok);
    }
    use_typed(f);
    let now_us = f.now_us();
    while matches!(f.state(), State::BackupSealing { .. }) {
        f.step(Event::Tick { now_us }, &mut Live);
    }
    assert_eq!(f.state(), State::CardBusy(Job::Write));
}

/// **A name the card called free and is taken is not written over**: the
/// save fails and says why, the file as it was. Nor does an agreement carry
/// over: with one file written over by its owner's word, the next save still
/// asks for its own.
#[test]
fn a_name_said_to_be_free_that_is_taken_is_refused() {
    let taken = Outcome::Failed(kassigner_fw::card::Error::Filesystem("Name already in use"));
    let mut sd = card_with(&[(b"SD0001  KAS", b"one"), (b"SD0002  KAS", b"two")]);
    let mut m = Memory::new();
    let mut f: Flow<'_, 6> = booted(&mut m, &[]);
    load(&mut f, &seedqr());

    for agreed_before in [false, true] {
        f.step(home_button(), &mut Live);
        if agreed_before {
            name_a_backup(&mut f, &mut sd, b"SD0001", true);
            assert_eq!(overwrite(&mut f, &mut sd), Screen::KpubEncrypt, "plain");
            seal(&mut f);
            assert!(f.card_request().replace, "agreed");
            run_job(&mut f, &mut sd, Job::Write);
            assert_ne!(on_card(&mut sd, b"SD0001  KAS"), b"one", "written over");
            let mut now_us = f.now_us();
            while f.state() != State::Home {
                now_us += ERROR_US;
                f.step(Event::Tick { now_us }, &mut Live);
                f.step(home_button(), &mut Live);
            }
        }
        name_a_backup(&mut f, &mut sd, b"SD0002", false);
        assert_eq!(f.state(), State::KpubEncrypt, "no OVERWRITE? asked");
        seal(&mut f);
        assert!(!f.card_request().replace);
        let out = run_job(&mut f, &mut sd, Job::Write);
        assert_eq!(
            out.screen,
            Screen::CardDone {
                job: Job::Write,
                outcome: taken
            }
        );
        assert_eq!(on_card(&mut sd, b"SD0002  KAS"), b"two", "as it was");
        let mut now_us = f.now_us();
        while f.state() != State::Home {
            now_us += ERROR_US;
            f.step(Event::Tick { now_us }, &mut Live);
            f.step(home_button(), &mut Live);
        }
    }
}
