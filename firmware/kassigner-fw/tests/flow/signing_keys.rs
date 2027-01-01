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

//! Signing Keys and Import Raw Key: the master, Kaspa and account keys
//! shown as kprv and as xprv, a private key shown, a raw key typed and
//! used, and its dialogs.

use super::*;

// ── Signing Keys ────────────────────────────────────────────────────────────

/// A key's text under `prefix`.
fn text_of(
    k: &kassigner_crypto::bip32::ExtendedPrivateKey,
    prefix: kassigner_crypto::bip32::PrivatePrefix,
) -> String {
    let mut out = [0u8; kassigner_crypto::bip32::XPRV_TEXT_MAX];
    let n = k.to_text(prefix, &mut out).unwrap();
    String::from_utf8(out[..n].to_vec()).unwrap()
}

/// A key's text, as kprv.
fn kprv_text(k: &kassigner_crypto::bip32::ExtendedPrivateKey) -> String {
    text_of(k, kassigner_crypto::bip32::PrivatePrefix::Kprv)
}

/// A key's text, as xprv.
fn xprv_text(k: &kassigner_crypto::bip32::ExtendedPrivateKey) -> String {
    text_of(k, kassigner_crypto::bip32::PrivatePrefix::Xprv)
}

/// Address key's DERIVING, on opening and after each change of chain or
/// index, and the tick that works the key out. No key is held while it is
/// up.
fn derived<const N: usize>(f: &mut Flow<'_, N>) -> kassigner_fw::flow::Output {
    assert_eq!(f.state(), State::KeyDeriving, "DERIVING first");
    assert!(!f.keeps_key(), "no key while it is worked out");
    let now_us = f.now_us() + 1;
    let out = f.step(Event::Tick { now_us }, &mut Live);
    assert_eq!(f.state(), State::Address, "the key, on the tick after");
    out
}

/// Export, Signing Keys, row `row`, from the home grid.
pub(crate) fn signing_key<const N: usize>(
    f: &mut Flow<'_, N>,
    row: usize,
) -> kassigner_fw::flow::Output {
    f.step(card(2), &mut Live);
    f.step(item(&menu::TOOLS, 1), &mut Live);
    f.step(
        tap_in(
            kassigner_fw::ui::backup::zone(SCALE, kassigner_fw::ui::backup::Target::Export)
                .unwrap(),
        ),
        &mut Live,
    );
    f.step(item(&menu::EXPORT, 2), &mut Live);
    assert_eq!(f.state(), SIGNING_KEYS);
    f.step(item(&menu::SIGNING_KEYS, row), &mut Live)
}

/// The Signing Keys menu.
const SIGNING_KEYS: State = State::Menu {
    menu: MenuId::SigningKeys,
    page: 0,
};

/// A key's menu of two text forms.
fn forms(level: KeyLevel) -> State {
    State::Menu {
        menu: level.menu(),
        page: 0,
    }
}

/// A row of a key's two forms, kprv then xprv: DERIVING, no key held while
/// it is up, then the key's text on the tick after.
fn form<const N: usize>(
    f: &mut Flow<'_, N>,
    level: KeyLevel,
    form: KeyForm,
) -> kassigner_fw::flow::Output {
    assert_eq!(f.state(), forms(level), "the key's two forms first");
    let (m, row) = (f.menu(level.menu()), usize::from(form == KeyForm::Xprv));
    let out = f.step(item(m, row), &mut Live);
    assert_eq!(out.screen, Screen::KprvDeriving { level });
    assert!(!f.keeps_key(), "nothing before the tick");
    let now_us = f.now_us() + 1;
    let out = f.step(Event::Tick { now_us }, &mut Live);
    assert_eq!(f.state(), State::Kprv { level, form });
    out
}

/// A key of the account keypad.
fn pad(k: kassigner_fw::ui::keypad::Key) -> Event<'static> {
    use kassigner_fw::ui::keypad;
    tap_in(keypad::zone(SCALE, keypad::Target::Key(k)).unwrap())
}

/// Account key, from the home grid: the keypad, `digits` typed, GO.
fn account_number<const N: usize>(f: &mut Flow<'_, N>, digits: &[u8]) {
    use kassigner_fw::ui::keypad::Key;
    signing_key(f, 2);
    assert_eq!(f.state(), State::AccountNumber);
    for &d in digits {
        f.step(pad(Key::Digit(d)), &mut Live);
    }
    f.step(pad(Key::Go), &mut Live);
}

/// A key's question, up and holding no key: read and answered SHOW.
fn show<const N: usize>(f: &mut Flow<'_, N>, key: Warned) -> kassigner_fw::flow::Output {
    assert_eq!(f.state(), State::KeyWarn(key), "the key's question first");
    assert!(!f.keeps_key(), "no key before SHOW");
    read(f);
    f.touch(answer(dialog::Target::Accept))
}

/// Master key, from the home grid: its question answered SHOW.
fn master_key<const N: usize>(f: &mut Flow<'_, N>) {
    signing_key(f, 0);
    show(f, Warned::Master);
}

/// Kaspa key, from the home grid: its question answered SHOW.
fn kaspa_key<const N: usize>(f: &mut Flow<'_, N>) {
    signing_key(f, 1);
    show(f, Warned::Kaspa);
}

/// Account key, from the home grid: its number, GO, its question answered
/// SHOW.
fn account_key<const N: usize>(f: &mut Flow<'_, N>, digits: &[u8]) {
    account_number(f, digits);
    show(f, Warned::Account);
}

/// Address key, from the home grid: its question, a seed's or a raw key's,
/// answered SHOW.
fn address_key<const N: usize>(f: &mut Flow<'_, N>, key: Warned) -> kassigner_fw::flow::Output {
    signing_key(f, 3);
    show(f, key)
}

/// A refusal's time, from the tick that starts its clock: home after it.
fn rest<const N: usize>(f: &mut Flow<'_, N>) {
    first_tick(f);
    let now_us = f.now_us() + REFUSED_US;
    f.step(Event::Tick { now_us }, &mut Live);
    assert_eq!(f.state(), State::Home);
}

/// A tap on the text of the address screen's layout, `single` as drawn.
fn on_text(single: bool) -> Event<'static> {
    use kassigner_fw::ui::address as screen;
    tap_in(screen::zone(SCALE, single, true, screen::Target::Address).unwrap())
}

/// **Master key's kprv is rusty-kaspa's**: a 24-word seed from rusty-kaspa's
/// own mnemonic vectors (the kaspa mainnet entry) gives the kprv rusty-kaspa
/// writes for it.
#[test]
fn kprv_master_is_rusty_kaspas() {
    let phrase = "cruise village slam canyon monster scrub myself farm add riot large board \
                  sentence outer nice coast raven bird scheme undo december blanket trim hero";
    let m = bip39::from_words(phrase.split(' ')).unwrap();
    let mut qr = [0u8; slot::SEEDQR_MAX];
    let n = slot::to_seedqr(&m, &mut qr);
    let mut mem = Memory::new();
    let mut f: Flow<'_, 6> = booted(&mut mem, &[]);
    load(&mut f, &qr[..n]);
    f.step(home_button(), &mut Live);
    master_key(&mut f);
    let out = form(&mut f, KeyLevel::Master, KeyForm::Kprv);
    assert_eq!(
        out.screen,
        Screen::Kprv {
            level: KeyLevel::Master,
            form: KeyForm::Kprv,
            account: Hidden(0)
        }
    );
    assert_eq!(
        f.key_text(),
        Some(
            "kprv5y2qurMHCsXYr8yytxy6ZwYWLtFbdtWWavDL6bPfz2fNLvnZymmNfE6KpQqNHHjb7mAWYCtuUkZPbkgUR19LSKS9VasqRR852L5GMVY8wf9"
        )
    );
}

/// **Kaspa key is the key at `m/44'/111111'`, in both forms.** The 12-word
/// "abandon" test seed's, worked out apart from this tree: the same key
/// under `kprv` and under `xprv`, and the parent whose fingerprint the
/// account's key carries.
#[test]
fn the_kaspa_key_is_the_one_above_the_account() {
    use kassigner_crypto::bip32::{ExtendedPrivateKey, PrivatePrefix};
    use kassigner_kaspa::derivation::SINGLE_ACCOUNT;
    const KPRV: &str = "kprv63oPgsEUSTMTvzGofBUwoM5yhrqVWTPP2JoZAihN5vXoeLtRFSYWbvkaZ3DGtViVajUtBFquqtFd9q9HJE78YQjdLDyN4fKGxRgsTYvMaGW";
    const XPRV: &str = "xprv9wnZLsHUEdsE8YaDfUvSJQE1mUarouHN1f4CZTRze14NHYfAHLXG4geEoWiJsPZYUQtZAxzdMpWDmGW3vb5J7EvqkJLT5b98D8Sc8XNirUQ";
    const ACCOUNT: &str = "kprv65YUEJDB9cdBQreWqeparu9zQnQJGCVqtp69WS23QZPiwP5XdmB94bydJsK37ehzbYWXYroSZupcW5zKAjyJbeqojEKVTBXJdJN5tdBtM6k";
    let phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon \
                  abandon about";
    let m = bip39::from_words(phrase.split(' ')).unwrap();
    let mut qr = [0u8; slot::SEEDQR_MAX];
    let n = slot::to_seedqr(&m, &mut qr);
    let mut mem = Memory::new();
    let mut f: Flow<'_, 6> = booted(&mut mem, &[]);
    load(&mut f, &qr[..n]);
    f.step(home_button(), &mut Live);

    kaspa_key(&mut f);
    form(&mut f, KeyLevel::Kaspa, KeyForm::Kprv);
    assert_eq!(f.key_text(), Some(KPRV));
    f.step(back_button(), &mut Live);
    form(&mut f, KeyLevel::Kaspa, KeyForm::Xprv);
    assert_eq!(f.key_text(), Some(XPRV));

    // One key, two texts; and the account's key is its child 0'.
    let (p, kprv) = ExtendedPrivateKey::from_text(KPRV.as_bytes()).unwrap();
    assert_eq!(p, PrivatePrefix::Kprv);
    let (p, xprv) = ExtendedPrivateKey::from_text(XPRV.as_bytes()).unwrap();
    assert_eq!(p, PrivatePrefix::Xprv);
    assert_eq!(kprv.private_key(), xprv.private_key());
    assert_eq!(kprv.chain_code(), xprv.chain_code());
    assert_eq!((kprv.depth(), kprv.child_number()), (2, SINGLE_ACCOUNT[1]));
    let account = kprv.derive_child(SINGLE_ACCOUNT[2]).unwrap();
    assert_eq!(kprv_text(&account), ACCOUNT);
    f.step(home_button(), &mut Live);
    account_key(&mut f, &[]);
    form(&mut f, KeyLevel::Account, KeyForm::Kprv);
    assert_eq!(f.key_text(), Some(ACCOUNT));
}

/// **Every key and form is the one worked out apart from this tree.** The
/// 12-word "abandon" test seed's master key and accounts 0 and 3 (its Kaspa
/// key is in the test above), as kprv and as xprv, against texts made by a
/// separate script (BIP39, BIP32 and Base58Check from the specifications
/// alone; its master xprv is the one BIP39 wallets give for this seed).
#[test]
fn each_key_and_form_matches_vectors_made_apart() {
    const MASTER: [&str; 2] = [
        "kprv5y2qurMHCsXYqi1QoHPHz5JDcJ1FBjYgerR5Dehe7q5Co3TDm7n9q2T4dPDBwYwNYDvMR9XNAkaghw94L49vqPzvWxipwqSxRzD9jWrgb29",
        "xprv9s21ZrQH143K3GJpoapnV8SFfukcVBSfeCficPSGfubmSFDxo1kuHnLisriDvSnRRuL2Qrg5ggqHKNVpxR86QEC8w35uxmGoggxtQTPvfUu",
    ];
    const ACCOUNT_0: [&str; 2] = [
        "kprv65YUEJDB9cdBQreWqeparu9zQnQJGCVqtp69WS23QZPiwP5XdmB94bydJsK37ehzbYWXYroSZupcW5zKAjyJbeqojEKVTBXJdJN5tdBtM6k",
        "xprv9yXdtJGAwo8wcQwvqxG5MxJ2UQ9fZePptALnuAkfxdvHaarGff9tXMsHZLp56YZ3VDvCYZxA5r5D7XM5o6wUAV329JgaU7M9t17pZTqtide",
    ];
    const ACCOUNT_3: [&str; 2] = [
        "kprv65YUEJDB9cdBZTDUBiRWR2CN4Dxdd2512yGaQ2PXKLbp7tCrVWZV4X1fuq7ytUyKkDUNLJcLFvtkcNBpWMNVKhnbD6LSqDYjo1ynHydWpXu",
        "xprv9yXdtJGAwo8wm1WtC1rzv5LQ7qhzvTxz2KXDnm89sR8Nm5ybXQYEXGuLAJd1sNpNdtt3L1m3ms9MDoYb8iLetXyodAhXr9Nb3ijWxpZV47X",
    ];
    let phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon \
                  abandon about";
    let m = bip39::from_words(phrase.split(' ')).unwrap();
    let mut qr = [0u8; slot::SEEDQR_MAX];
    let n = slot::to_seedqr(&m, &mut qr);
    let mut mem = Memory::new();
    let mut f: Flow<'_, 6> = booted(&mut mem, &[]);
    load(&mut f, &qr[..n]);

    let both = |f: &mut Flow<'_, 6>, level: KeyLevel, want: [&str; 2]| {
        form(f, level, KeyForm::Kprv);
        assert_eq!(f.key_text(), Some(want[0]), "{level:?} kprv");
        f.step(back_button(), &mut Live);
        form(f, level, KeyForm::Xprv);
        assert_eq!(f.key_text(), Some(want[1]), "{level:?} xprv");
        f.step(home_button(), &mut Live);
    };
    f.step(home_button(), &mut Live);
    master_key(&mut f);
    both(&mut f, KeyLevel::Master, MASTER);
    account_key(&mut f, &[]);
    both(&mut f, KeyLevel::Account, ACCOUNT_0);
    account_key(&mut f, &[3]);
    both(&mut f, KeyLevel::Account, ACCOUNT_3);
}

/// **A seed's passphrase is in every key shown.** The "abandon" seed loaded
/// with the passphrase `a`: its master key, Kaspa key and account 0, against
/// texts made by the same separate script, none of them the keys the seed
/// gives without it.
#[test]
fn the_passphrase_is_in_every_key() {
    const MASTER: &str = "kprv5y2qurMHCsXYptvCPM4JUAyRuAMeZ1NiZXHDEfSrom2BGPphTAqSobWskFG1c69GARQoRZGUk9bViAPSjnQAqeFyosCf8aeCe3ggtpdUq91";
    const KASPA: &str = "xprv9w4ZowEdUsGYtRaYqCqKxs9PV2Zxkbd17miFaxAgEy74spzYXW1CXMc8fov6hrYG8k7BXDz1wGk3WGYagDqRhhLfPDebQnAp8dgdk32krWo";
    const ACCOUNT_0: &str = "kprv667jZmfJgXeqL7F6DZCpkFw2ZWS7kWP946GSP1iHTLXnNhZuHqyQUPwWYfhWLKfJNa6ERckL8GaohdHHFxAFnwLexQVHombBcmyHgQHtEB2";
    let phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon \
                  abandon about";
    let m = bip39::from_words(phrase.split(' ')).unwrap();
    let mut qr = [0u8; slot::SEEDQR_MAX];
    let n = slot::to_seedqr(&m, &mut qr);
    let mut mem = Memory::new();
    let mut f: Flow<'_, 6> = booted(&mut mem, &[]);
    f.step(scan(), &mut Live);
    f.step(Event::Code(&qr[..n]), &mut Live);
    f.touch(answer(dialog::Target::Accept));
    assert_eq!(f.state(), State::Passphrase { page: 0 });
    // The passphrase, and again.
    for _ in 0..2 {
        f.step(key(0, keyboard::Key::Char(b'a')), &mut Live);
        f.step(key(0, keyboard::Key::Ok), &mut Live);
    }
    use_typed(&mut f);
    opened(&mut f);
    f.step(home_button(), &mut Live);

    master_key(&mut f);
    form(&mut f, KeyLevel::Master, KeyForm::Kprv);
    assert_eq!(f.key_text(), Some(MASTER));
    f.step(home_button(), &mut Live);
    kaspa_key(&mut f);
    form(&mut f, KeyLevel::Kaspa, KeyForm::Xprv);
    assert_eq!(f.key_text(), Some(KASPA));
    f.step(home_button(), &mut Live);
    account_key(&mut f, &[]);
    form(&mut f, KeyLevel::Account, KeyForm::Kprv);
    assert_eq!(f.key_text(), Some(ACCOUNT_0));
}

/// **Signing Keys shows the four keys and keeps none**: Master key (`m`),
/// Kaspa key (`m/44'/111111'`) after its question, Account key
/// (`m/44'/111111'/0'` with its origin), each as kprv and as xprv with its
/// code, and Address key, the Address screen over each address's key. Once
/// left, no key is held.
#[test]
fn signing_keys_shows_the_four_keys() {
    use kassigner_crypto::bip32::ExtendedPrivateKey;
    use kassigner_fw::ui::{address as screen, keypad};
    use kassigner_kaspa::derivation::SINGLE_ACCOUNT;
    let mut mem = Memory::new();
    let mut f: Flow<'_, 6> = seeded(&mut mem);
    let master = master_of(&mnemonic());

    // Master key: its two forms, then the key in each.
    master_key(&mut f);
    form(&mut f, KeyLevel::Master, KeyForm::Kprv);
    let text = f.key_text().unwrap().to_owned();
    assert_eq!(text, kprv_text(&master));
    let (_, k) = ExtendedPrivateKey::from_text(text.as_bytes()).unwrap();
    assert_eq!(k.depth(), 0);
    let out = f.step(on_text(true), &mut Live);
    assert_eq!(
        out.screen,
        Screen::KprvQr {
            level: KeyLevel::Master,
            form: KeyForm::Kprv
        }
    );
    assert_eq!(read_back(&f.key_code().unwrap()), text.as_bytes());
    f.step(on_text(true), &mut Live);
    assert_eq!(
        f.state(),
        State::Kprv {
            level: KeyLevel::Master,
            form: KeyForm::Kprv
        }
    );
    f.step(back_button(), &mut Live);
    assert_eq!(f.state(), forms(KeyLevel::Master), "back to its two forms");
    assert!(!f.keeps_key());
    assert!(f.key_code().is_none());
    form(&mut f, KeyLevel::Master, KeyForm::Xprv);
    let text = f.key_text().unwrap().to_owned();
    assert_eq!(text, xprv_text(&master));
    assert!(text.starts_with("xprv"));
    f.step(on_text(true), &mut Live);
    assert_eq!(read_back(&f.key_code().unwrap()), text.as_bytes());
    f.step(on_text(true), &mut Live);
    f.step(back_button(), &mut Live);
    f.step(back_button(), &mut Live);
    assert_eq!(f.state(), SIGNING_KEYS, "and from them to Signing Keys");
    assert!(!f.keeps_key());

    // Kaspa key: the question first. A tap as it comes up answers nothing;
    // Cancel returns; SHOW goes on.
    let out = f.step(item(&menu::SIGNING_KEYS, 1), &mut Live);
    assert_eq!(
        out.screen,
        Screen::KeyWarn {
            key: Warned::Kaspa,
            account: Hidden(0)
        }
    );
    f.touch(answer(dialog::Target::Accept));
    assert_eq!(
        f.state(),
        State::KeyWarn(Warned::Kaspa),
        "before it has been read"
    );
    read(&mut f);
    f.touch(answer(dialog::Target::Cancel));
    assert_eq!(f.state(), SIGNING_KEYS);
    f.step(item(&menu::SIGNING_KEYS, 1), &mut Live);
    read(&mut f);
    f.touch(answer(dialog::Target::Accept));
    let kaspa = master.derive_path(&SINGLE_ACCOUNT[..2]).unwrap();
    form(&mut f, KeyLevel::Kaspa, KeyForm::Kprv);
    let text = f.key_text().unwrap().to_owned();
    assert_eq!(text, kprv_text(&kaspa));
    let (_, k) = ExtendedPrivateKey::from_text(text.as_bytes()).unwrap();
    assert_eq!((k.depth(), k.child_number()), (2, SINGLE_ACCOUNT[1]));
    let purpose = master.derive_path(&SINGLE_ACCOUNT[..1]).unwrap();
    assert_eq!(k.parent_fingerprint(), purpose.fingerprint());
    f.step(back_button(), &mut Live);
    form(&mut f, KeyLevel::Kaspa, KeyForm::Xprv);
    assert_eq!(f.key_text(), Some(xprv_text(&kaspa).as_str()));
    f.step(home_button(), &mut Live);
    assert!(!f.keeps_key());

    // Account key: the keypad on account 0, then that account's key with
    // its origin.
    let out = signing_key(&mut f, 2);
    assert_eq!(
        out.screen,
        Screen::AccountNumber {
            typed: Hidden(*b"0\0\0\0\0"),
            len: 1
        }
    );
    f.step(pad(keypad::Key::Go), &mut Live);
    show(&mut f, Warned::Account);
    let out = form(&mut f, KeyLevel::Account, KeyForm::Kprv);
    assert_eq!(
        out.screen,
        Screen::Kprv {
            level: KeyLevel::Account,
            form: KeyForm::Kprv,
            account: Hidden(0)
        }
    );
    let text = f.key_text().unwrap().to_owned();
    let account = master.derive_path(&SINGLE_ACCOUNT).unwrap();
    assert_eq!(text, kprv_text(&account));
    let (_, k) = ExtendedPrivateKey::from_text(text.as_bytes()).unwrap();
    assert_eq!(k.depth(), 3);
    assert_eq!(k.child_number(), SINGLE_ACCOUNT[2]);
    assert_eq!(k.parent_fingerprint(), kaspa.fingerprint());
    f.step(on_text(true), &mut Live);
    assert_eq!(read_back(&f.key_code().unwrap()), text.as_bytes());
    f.step(on_text(true), &mut Live);
    f.step(back_button(), &mut Live);
    form(&mut f, KeyLevel::Account, KeyForm::Xprv);
    assert_eq!(f.key_text(), Some(xprv_text(&account).as_str()));
    f.step(home_button(), &mut Live);
    assert_eq!(f.state(), State::Home);
    assert!(!f.keeps_key());

    // Address key: DERIVING first, a tap on it nothing; then receive key 0,
    // the picker, the keypad, the code, each change under DERIVING.
    let w = wallet();
    let out = address_key(&mut f, Warned::Address);
    assert_eq!(out.screen, Screen::KeyDeriving);
    f.touch(back_button());
    assert_eq!(f.state(), State::KeyDeriving, "a tap while it derives");
    let out = derived(&mut f);
    assert_eq!(
        out.screen,
        Screen::PrivateKey {
            change: false,
            index: 0,
            single: false
        }
    );
    assert_eq!(
        f.key_text(),
        Some(private_hex(&w, Path::receive(0)).as_str())
    );
    assert_eq!(f.address_text(), "", "no address on the key's screen");
    let on = |t, first| tap_in(screen::zone(SCALE, false, first, t).expect("on the screen"));
    f.step(on(screen::Target::After, true), &mut Live);
    derived(&mut f);
    assert_eq!(
        f.key_text(),
        Some(private_hex(&w, Path::receive(1)).as_str())
    );
    f.step(on(screen::Target::Chain, false), &mut Live);
    let out = derived(&mut f);
    assert_eq!(
        out.screen,
        Screen::PrivateKey {
            change: true,
            index: 0,
            single: false
        }
    );
    assert_eq!(
        f.key_text(),
        Some(private_hex(&w, Path::change(0)).as_str())
    );
    f.step(on(screen::Target::Index, true), &mut Live);
    assert_eq!(f.state(), State::AddressIndex);
    assert!(f.key_text().is_some(), "held while the keypad is up");
    for d in [7, 0, 0, 0, 0] {
        f.step(pad(keypad::Key::Digit(d)), &mut Live);
    }
    f.step(pad(keypad::Key::Go), &mut Live);
    derived(&mut f);
    assert_eq!(
        f.key_text(),
        Some(private_hex(&w, Path::change(70_000)).as_str())
    );
    let out = f.step(on(screen::Target::Address, false), &mut Live);
    assert_eq!(
        out.screen,
        Screen::PrivateKeyQr {
            change: true,
            index: 70_000
        }
    );
    assert_eq!(
        read_back(&f.key_code().unwrap()),
        private_hex(&w, Path::change(70_000)).as_bytes()
    );
    f.step(on(screen::Target::Address, false), &mut Live);
    assert_eq!(f.state(), State::Address);
    f.step(back_button(), &mut Live);
    assert_eq!(f.state(), SIGNING_KEYS);
    assert!(!f.keeps_key());

    // Address, after it: addresses again.
    f.step(home_button(), &mut Live);
    seed_tool(&mut f, 3);
    let out = f.step(Event::Tick { now_us: 2 }, &mut Live);
    assert_eq!(
        out.screen,
        Screen::Address {
            change: false,
            index: 0,
            single: false
        }
    );
    assert_eq!(f.address_text(), address_of(Path::receive(0)));
    assert!(!f.keeps_key());
}

/// **Every Signing Keys row asks before it shows a key.** Master, Kaspa and
/// Address key ask on the row's tap, Account key after its number's GO,
/// with that number in the question. No key is held while a question is
/// up. A tap as it comes up answers nothing, nor does a slide onto SHOW;
/// Cancel and Back return to Signing Keys, Home goes home, and only SHOW
/// goes on. A row refused is refused before its question.
#[test]
fn every_key_asks_before_it_is_shown() {
    let mut mem = Memory::new();
    let mut f: Flow<'_, 6> = seeded(&mut mem);
    let asked = |key, account| Screen::KeyWarn {
        key,
        account: Hidden(account),
    };
    for (row, key) in [
        (0, Warned::Master),
        (1, Warned::Kaspa),
        (3, Warned::Address),
    ] {
        f.step(home_button(), &mut Live);
        let out = signing_key(&mut f, row);
        assert_eq!(out.screen, asked(key, 0), "row {row}");
        assert!(!f.keeps_key(), "{key:?}: nothing derived yet");
        f.touch(answer(dialog::Target::Accept));
        assert_eq!(f.state(), State::KeyWarn(key), "before it has been read");
        read(&mut f);
        slide(
            &mut f,
            point(answer(dialog::Target::Cancel)),
            point(answer(dialog::Target::Accept)),
        );
        assert_eq!(f.state(), State::KeyWarn(key), "a slide onto SHOW");
        f.touch(answer(dialog::Target::Cancel));
        assert_eq!(f.state(), SIGNING_KEYS, "{key:?}: Cancel");
        f.step(item(&menu::SIGNING_KEYS, row), &mut Live);
        read(&mut f);
        f.touch(back_button());
        assert_eq!(f.state(), SIGNING_KEYS, "{key:?}: Back");
        assert!(!f.keeps_key(), "{key:?}: Back made no key");
        f.step(item(&menu::SIGNING_KEYS, row), &mut Live);
        read(&mut f);
        f.touch(home_button());
        assert_eq!(f.state(), State::Home, "{key:?}: Home");
        assert!(!f.keeps_key(), "{key:?}: and no key was made");
    }

    // Account key: the keypad first, then the question with the number.
    account_number(&mut f, &[3]);
    assert_eq!(f.state(), State::KeyWarn(Warned::Account));
    read(&mut f);
    f.touch(answer(dialog::Target::Cancel));
    assert_eq!(f.state(), SIGNING_KEYS, "Cancel, not back to the keypad");
    f.step(home_button(), &mut Live);
    account_number(&mut f, &[3]);
    read(&mut f);
    f.touch(back_button());
    assert_eq!(f.state(), SIGNING_KEYS, "Back, the same");
    assert!(!f.keeps_key(), "and neither made a key");
    f.step(home_button(), &mut Live);
    account_number(&mut f, &[3]);
    let out = f.step(Event::Tick { now_us: f.now_us() }, &mut Live);
    assert_eq!(out.screen, asked(Warned::Account, 3));
    show(&mut f, Warned::Account);
    assert_eq!(f.state(), forms(KeyLevel::Account));

    // SHOW on Address key goes on to the address screen's key, held while
    // its screens are up and wiped once they are left.
    f.step(home_button(), &mut Live);
    address_key(&mut f, Warned::Address);
    derived(&mut f);
    assert!(f.key_text().is_some());
    assert!(f.keeps_key(), "held while it is shown");
    f.step(home_button(), &mut Live);
    assert!(!f.keeps_key(), "and wiped on the way out");

    // A raw key has no account above it, and its question says so; the rows
    // that need a master key are refused with no question.
    let hex = private_hex(&wallet(), Path::receive(5));
    let mut mem = Memory::new();
    let mut f: Flow<'_, 6> = booted(&mut mem, &[]);
    raw_key_keyboard(&mut f);
    type_hex(&mut f, &hex);
    let out = f.step(hex_key(&f, keyboard::Key::Ok), &mut Live);
    settled(&mut f, out);
    read(&mut f);
    f.touch(answer(dialog::Target::Accept));
    while matches!(f.state(), State::Opening { .. }) {
        f.step(
            Event::Tick {
                now_us: 2_000_000_000,
            },
            &mut Live,
        );
    }
    f.step(home_button(), &mut Live);
    for row in 0..3 {
        signing_key(&mut f, row);
        assert_eq!(f.state(), State::Refused(Refusal::NoMaster), "row {row}");
        rest(&mut f);
    }
    let out = signing_key(&mut f, 3);
    assert_eq!(out.screen, asked(Warned::RawKey, 0));
    read(&mut f);
    f.touch(answer(dialog::Target::Cancel));
    assert_eq!(f.state(), SIGNING_KEYS, "a raw key's: Cancel");
    f.step(item(&menu::SIGNING_KEYS, 3), &mut Live);
    read(&mut f);
    f.touch(back_button());
    assert_eq!(f.state(), SIGNING_KEYS, "a raw key's: Back");
    assert!(!f.keeps_key(), "and neither made a key");
    f.step(item(&menu::SIGNING_KEYS, 3), &mut Live);
    show(&mut f, Warned::RawKey);
    derived(&mut f);
    assert_eq!(f.key_text(), Some(hex.as_str()));
}

/// **Account key takes the account's number.** Its keypad opens on 0, the
/// account the unit signs for; a digit replaces that lone 0; five digits at
/// most; C clears, and GO on nothing does nothing. The key is the one at
/// `m/44'/111111'/n'`, its number on its screen, and the next visit opens
/// on 0 again.
#[test]
fn account_key_takes_the_accounts_number() {
    use kassigner_crypto::bip32::ExtendedPrivateKey;
    use kassigner_fw::ui::keypad::Key;
    use kassigner_kaspa::derivation::{single_account, SINGLE_ACCOUNT};
    let mut mem = Memory::new();
    let mut f: Flow<'_, 6> = seeded(&mut mem);
    let master = master_of(&mnemonic());
    let typed = |out: kassigner_fw::flow::Output| match out.screen {
        Screen::AccountNumber { typed, len } => {
            String::from_utf8(typed.0[..usize::from(len)].to_vec()).unwrap()
        }
        other => panic!("{other:?}"),
    };

    assert_eq!(typed(signing_key(&mut f, 2)), "0");
    let out = f.step(pad(Key::Digit(3)), &mut Live);
    assert_eq!(typed(out), "3", "the lone 0 replaced");
    let out = f.step(pad(Key::Digit(0)), &mut Live);
    assert_eq!(typed(out), "30");
    let out = f.step(pad(Key::Clear), &mut Live);
    assert_eq!(typed(out), "");
    f.step(pad(Key::Go), &mut Live);
    assert_eq!(f.state(), State::AccountNumber, "GO on nothing");
    let mut out = None;
    for d in [9, 9, 9, 9, 9, 9] {
        out = Some(f.step(pad(Key::Digit(d)), &mut Live));
    }
    assert_eq!(typed(out.unwrap()), "99999", "five digits at most");
    f.step(back_button(), &mut Live);
    assert_eq!(f.state(), SIGNING_KEYS);

    // Account 3, in both forms.
    f.step(home_button(), &mut Live);
    account_key(&mut f, &[3]);
    let out = form(&mut f, KeyLevel::Account, KeyForm::Kprv);
    assert_eq!(
        out.screen,
        Screen::Kprv {
            level: KeyLevel::Account,
            form: KeyForm::Kprv,
            account: Hidden(3)
        }
    );
    assert!(
        !format!("{:?}", out.screen).contains('3'),
        "the account's number is not printed: {:?}",
        out.screen
    );
    let third = master.derive_path(&single_account(3)).unwrap();
    let text = f.key_text().unwrap().to_owned();
    assert_eq!(text, kprv_text(&third));
    let (_, k) = ExtendedPrivateKey::from_text(text.as_bytes()).unwrap();
    assert_eq!(k.depth(), 3);
    assert_eq!(k.child_number(), single_account(3)[2]);
    let kaspa = master.derive_path(&SINGLE_ACCOUNT[..2]).unwrap();
    assert_eq!(k.parent_fingerprint(), kaspa.fingerprint());
    assert_ne!(
        text,
        kprv_text(&master.derive_path(&SINGLE_ACCOUNT).unwrap()),
        "not account 0"
    );
    f.step(back_button(), &mut Live);
    form(&mut f, KeyLevel::Account, KeyForm::Xprv);
    assert_eq!(f.key_text(), Some(xprv_text(&third).as_str()));

    // The largest number the keypad takes.
    f.step(home_button(), &mut Live);
    account_key(&mut f, &[9, 9, 9, 9, 9]);
    form(&mut f, KeyLevel::Account, KeyForm::Kprv);
    let last = master.derive_path(&single_account(99_999)).unwrap();
    assert_eq!(f.key_text(), Some(kprv_text(&last).as_str()));

    // And 0 again on the next visit.
    f.step(home_button(), &mut Live);
    assert_eq!(typed(signing_key(&mut f, 2)), "0");
}

/// **Signing Keys follows the seed in use**: a v1.0.7 xprv backup at the
/// master, or at the account. The account one has no master above it: no
/// Master key, no Kaspa key and no account but `0'`, whose key keeps the
/// zero parent fingerprint v1.0.7 wrote.
#[test]
fn signing_keys_follow_the_seed_in_use() {
    use kassigner_crypto::bip32::ExtendedPrivateKey;
    use kassigner_kaspa::bip32_public::ChildNumber;
    use kassigner_kaspa::derivation::{single_account, SINGLE_ACCOUNT};
    let master = master_of(&mnemonic());
    let account = master.derive_path(&SINGLE_ACCOUNT).unwrap();
    let w = wallet();

    // A master xprv: every key, as from the words.
    let mut mem = Memory::new();
    let mut f: Flow<'_, 6> = booted(&mut mem, &[]);
    restore_xprv(&mut f, master.clone());
    master_key(&mut f);
    form(&mut f, KeyLevel::Master, KeyForm::Kprv);
    assert_eq!(f.key_text(), Some(kprv_text(&master).as_str()));
    f.step(home_button(), &mut Live);
    kaspa_key(&mut f);
    form(&mut f, KeyLevel::Kaspa, KeyForm::Kprv);
    let kaspa = master.derive_path(&SINGLE_ACCOUNT[..2]).unwrap();
    assert_eq!(f.key_text(), Some(kprv_text(&kaspa).as_str()));
    f.step(home_button(), &mut Live);
    account_key(&mut f, &[]);
    form(&mut f, KeyLevel::Account, KeyForm::Kprv);
    assert_eq!(f.key_text(), Some(kprv_text(&account).as_str()));
    f.step(home_button(), &mut Live);
    account_key(&mut f, &[2]);
    form(&mut f, KeyLevel::Account, KeyForm::Kprv);
    let second = master.derive_path(&single_account(2)).unwrap();
    assert_eq!(f.key_text(), Some(kprv_text(&second).as_str()));
    f.step(home_button(), &mut Live);
    address_key(&mut f, Warned::Address);
    derived(&mut f);
    assert_eq!(
        f.key_text(),
        Some(private_hex(&w, Path::receive(0)).as_str())
    );

    // An account xprv as v1.0.7 wrote one from an xprv slot: zero parent.
    let v107 = ExtendedPrivateKey::from_parts(
        account.private_key(),
        account.chain_code(),
        3,
        [0; 4],
        ChildNumber(SINGLE_ACCOUNT[2].0),
    )
    .unwrap();
    let mut mem = Memory::new();
    let mut f: Flow<'_, 6> = booted(&mut mem, &[]);
    restore_xprv(&mut f, v107.clone());
    for row in [0, 1] {
        signing_key(&mut f, row);
        assert_eq!(
            f.state(),
            State::Refused(Refusal::NoMaster),
            "no master above it, row {row}"
        );
        assert!(!f.keeps_key());
        rest(&mut f);
    }
    account_number(&mut f, &[1]);
    assert_eq!(
        f.state(),
        State::Refused(Refusal::NoMaster),
        "no way from account 0 to account 1"
    );
    rest(&mut f);
    account_key(&mut f, &[]);
    form(&mut f, KeyLevel::Account, KeyForm::Kprv);
    assert_eq!(f.key_text(), Some(kprv_text(&v107).as_str()));
    assert_ne!(kprv_text(&v107), kprv_text(&account), "the origin kept");
    f.step(back_button(), &mut Live);
    form(&mut f, KeyLevel::Account, KeyForm::Xprv);
    assert_eq!(f.key_text(), Some(xprv_text(&v107).as_str()));
    f.step(home_button(), &mut Live);
    address_key(&mut f, Warned::Address);
    derived(&mut f);
    assert_eq!(
        f.key_text(),
        Some(private_hex(&w, Path::receive(0)).as_str())
    );
}

/// **Import Raw Key takes a private key in hex and uses it.** OK needs all
/// 64 digits; zero is refused. A raw key has no checksum, so its address is
/// shown first, Cancel keeping the text for a typo. Master, Kaspa and
/// Account key are refused, a raw key having no tree.
#[test]
fn a_raw_key_is_typed_and_used() {
    use kassigner_fw::flow::{Typing, RAW_KEY_HEX};
    let hex = private_hex(&wallet(), Path::receive(5));
    let mut mem = Memory::new();
    let mut f: Flow<'_, 6> = booted(&mut mem, &[]);

    let out = raw_key_keyboard(&mut f);
    assert_eq!(f.state(), State::RawKey);
    assert!(matches!(
        out.screen,
        Screen::Keyboard {
            typing: Typing::RawKey,
            page: keyboard::HEX_PAGE,
            ..
        }
    ));

    // Short of 64: OK does nothing; Back wipes the text.
    type_hex(&mut f, &hex[..10]);
    assert_eq!(f.typed().0, &hex[..10]);
    f.step(hex_key(&f, keyboard::Key::Ok), &mut Live);
    assert_eq!(f.state(), State::RawKey);
    f.step(back_button(), &mut Live);
    assert_eq!(
        f.state(),
        State::Menu {
            menu: MenuId::Import,
            page: 0
        }
    );
    assert_eq!(f.typed().0, "");

    // Zero is no key.
    f.step(item(&menu::IMPORT, 2), &mut Live);
    type_hex(&mut f, &"0".repeat(RAW_KEY_HEX));
    assert_eq!(
        f.keyboard_note(),
        Some(keyboard::Note::Count { used: 64, of: 64 })
    );
    let out = f.step(hex_key(&f, keyboard::Key::Ok), &mut Live);
    settled(&mut f, out);
    assert_eq!(f.state(), State::Refused(Refusal::NotAKey));
    assert_eq!(f.typed().0, "");
    first_tick(&mut f);
    f.step(
        Event::Tick {
            now_us: 1_000_000_000,
        },
        &mut Live,
    );
    assert_eq!(f.state(), State::Home);

    // A key: its address first; Cancel keeps the text.
    raw_key_keyboard(&mut f);
    type_hex(&mut f, &hex);
    assert_eq!(f.typed().0, hex);
    let out = f.step(hex_key(&f, keyboard::Key::Ok), &mut Live);
    let out = settled(&mut f, out);
    assert_eq!(out.screen, Screen::RawKeyConfirm);
    assert_eq!(f.address_text(), address_of(Path::receive(5)));
    read(&mut f);
    f.touch(answer(dialog::Target::Cancel));
    assert_eq!(f.state(), State::RawKey);
    assert_eq!(f.typed().0, hex, "the text, to put a typo right");

    // IMPORT: stored, opened, shown back.
    let out = f.step(hex_key(&f, keyboard::Key::Ok), &mut Live);
    settled(&mut f, out);
    assert_eq!(f.state(), State::RawKeyConfirm);
    read(&mut f);
    f.touch(answer(dialog::Target::Accept));
    assert_eq!(f.typed().0, "");
    while matches!(f.state(), State::Opening { .. }) {
        f.step(
            Event::Tick {
                now_us: 2_000_000_000,
            },
            &mut Live,
        );
    }
    assert!(matches!(f.state(), State::Seeds { .. }), "{:?}", f.state());
    f.step(home_button(), &mut Live);
    address_key(&mut f, Warned::RawKey);
    let out = derived(&mut f);
    assert_eq!(
        out.screen,
        Screen::PrivateKey {
            change: false,
            index: 0,
            single: true
        }
    );
    assert_eq!(f.key_text(), Some(hex.as_str()));
    f.step(home_button(), &mut Live);
    for row in 0..3 {
        signing_key(&mut f, row);
        assert_eq!(f.state(), State::Refused(Refusal::NoMaster), "row {row}");
        first_tick(&mut f);
        let now_us = f.now_us() + REFUSED_US;
        f.step(Event::Tick { now_us }, &mut Live);
        assert_eq!(f.state(), State::Home);
    }
    // No kpub either, of the account or as a cosigner: both come from a
    // master key, and the refusal says that, not "mnemonic seed".
    for row in [0, 2] {
        watch_only(&mut f, row);
        first_tick(&mut f);
        assert_eq!(
            f.state(),
            State::Refused(Refusal::NoMaster),
            "Watch-Only row {row}"
        );
        let now_us = f.now_us() + REFUSED_US;
        f.step(Event::Tick { now_us }, &mut Live);
    }
}

/// **LOAD SEED? and IMPORT KEY? answer only a tap down and up on the same
/// answer**, as CONFIRM SEND? does: not a slide, nor a lift with no press.
#[test]
fn a_slide_on_a_dialog_answers_nothing() {
    let (accept, cancel, back) = (
        point(answer(dialog::Target::Accept)),
        point(answer(dialog::Target::Cancel)),
        point(back_button()),
    );
    let middle = (160, 120);
    let slides = [
        (cancel, accept),
        (accept, cancel),
        (middle, accept),
        (back, accept),
        (accept, back),
        (middle, middle),
    ];

    // LOAD SEED?
    let mut m = Memory::new();
    let mut f: Flow<'_, 6> = booted(&mut m, &[]);
    f.step(scan(), &mut Live);
    let digits = seedqr();
    f.step(Event::Code(&digits), &mut Live);
    assert_eq!(f.state(), State::Loading);
    for (from, to) in slides {
        slide(&mut f, from, to);
        assert_eq!(f.state(), State::Loading, "down at {from:?}, up at {to:?}");
    }
    f.step(answer(dialog::Target::Accept), &mut Live);
    assert_eq!(f.state(), State::Loading, "a bare lift on Load");
    f.touch(answer(dialog::Target::Accept));
    assert_ne!(f.state(), State::Loading, "down and up on Load");

    // IMPORT KEY?
    let hex = private_hex(&wallet(), Path::receive(5));
    let mut m = Memory::new();
    let mut f: Flow<'_, 6> = booted(&mut m, &[]);
    raw_key_keyboard(&mut f);
    type_hex(&mut f, &hex);
    let out = f.step(hex_key(&f, keyboard::Key::Ok), &mut Live);
    settled(&mut f, out);
    assert_eq!(f.state(), State::RawKeyConfirm);
    read(&mut f);
    for (from, to) in slides {
        slide(&mut f, from, to);
        assert_eq!(
            f.state(),
            State::RawKeyConfirm,
            "down at {from:?}, up at {to:?}"
        );
        assert_eq!(f.seed_count(), 0);
    }
    f.step(answer(dialog::Target::Accept), &mut Live);
    assert_eq!(f.state(), State::RawKeyConfirm, "a bare lift on IMPORT");
    assert_eq!(f.seed_count(), 0);
    f.touch(answer(dialog::Target::Accept));
    assert_eq!(f.seed_count(), 1, "down and up on IMPORT");
}

/// **A double tap answers neither IMPORT KEY? nor SIGN MESSAGE?** Each is
/// put up by a button under its answer: the hex keyboard's OK, a raw key's
/// message SIGN. No tap answers until the question has been up
/// [`SETTLE_US`]; from then on one does.
#[test]
fn a_double_tap_answers_neither_question() {
    use kassigner_fw::flow::Typing;
    use kassigner_fw::ui::address as screen;
    let accept = dialog::zone(SCALE, dialog::Target::Accept).unwrap();
    // A point in both a button and the answer put over it.
    let over = |button: Zone| {
        let (x, y) = (button.x.max(accept.x), button.y.max(accept.y));
        assert!(button.contains(x, y) && accept.contains(x, y), "{button:?}");
        Event::Tap { x, y }
    };

    // IMPORT KEY?, over the hex keyboard's OK.
    let hex = private_hex(&wallet(), Path::receive(5));
    let mut mem = Memory::new();
    let mut f: Flow<'_, 6> = booted(&mut mem, &[]);
    raw_key_keyboard(&mut f);
    type_hex(&mut f, &hex);
    let mode = Typing::RawKey.mode(f.typed_full());
    let ok = keyboard::zone_in(
        SCALE,
        keyboard::HEX_PAGE,
        mode,
        keyboard::Target::Key(keyboard::Key::Ok),
    )
    .unwrap();
    let twice = over(ok);
    // Time goes by on the keyboard: the question's time is its own, from
    // when it comes up, not the keyboard's.
    let typing = f.now_us() + 10 * SETTLE_US;
    f.step(Event::Tick { now_us: typing }, &mut Live);
    let out = f.touch(twice);
    settled(&mut f, out);
    assert_eq!(f.state(), State::RawKeyConfirm, "OK");
    let up = f.now_us();
    f.touch(twice);
    assert_eq!(f.state(), State::RawKeyConfirm, "the second tap");
    f.step(
        Event::Tick {
            now_us: up + SETTLE_US - 1,
        },
        &mut Live,
    );
    f.touch(twice);
    assert_eq!(f.state(), State::RawKeyConfirm, "short of the time");
    assert_eq!(f.seed_count(), 0);
    f.step(
        Event::Tick {
            now_us: up + SETTLE_US,
        },
        &mut Live,
    );
    f.touch(twice);
    assert_eq!(f.seed_count(), 1, "once the question has been up");
    while matches!(f.state(), State::Opening { .. }) {
        f.step(
            Event::Tick {
                now_us: 2_000_000_000,
            },
            &mut Live,
        );
    }
    f.step(home_button(), &mut Live);

    // SIGN MESSAGE?, over the message's SIGN, for a raw key.
    sign_message(&mut f, 0);
    type_message(&mut f, "Hello Kaspa!");
    let twice = over(screen::zone(SCALE, false, true, screen::Target::Index).unwrap());
    f.touch(twice);
    assert_eq!(f.state(), State::MessageConfirm, "SIGN");
    let up = f.now_us();
    f.touch(twice);
    assert_eq!(f.state(), State::MessageConfirm, "the second tap");
    f.step(
        Event::Tick {
            now_us: up + SETTLE_US - 1,
        },
        &mut Live,
    );
    f.touch(twice);
    assert_eq!(f.state(), State::MessageConfirm, "short of the time");
    assert!(f.signature_text().is_empty());
    f.step(
        Event::Tick {
            now_us: up + SETTLE_US,
        },
        &mut Live,
    );
    f.touch(twice);
    assert_eq!(
        f.state(),
        State::MessageSigning,
        "once the question has been up"
    );
}

/// **A raw key signs a message under its own address, after Address key**
/// left the Address screen in its key mode (Sign Message with a raw key
/// asks at once, with no Address screen to reset it). SIGN MESSAGE? and the
/// result show the key's address, and the signature verifies against it.
#[test]
fn a_raw_key_signs_under_its_address_after_private_key() {
    use kassigner_fw::ui::address as screen;
    use kassigner_kaspa::address::{decode, Version};
    use kassigner_kaspa::sighash::personal_message_hash;
    let hex = private_hex(&wallet(), Path::receive(5));
    let address = address_of(Path::receive(5));
    let mut mem = Memory::new();
    let mut f: Flow<'_, 6> = booted(&mut mem, &[]);
    raw_key_keyboard(&mut f);
    type_hex(&mut f, &hex);
    let out = f.step(hex_key(&f, keyboard::Key::Ok), &mut Live);
    settled(&mut f, out);
    read(&mut f);
    f.touch(answer(dialog::Target::Accept));
    while matches!(f.state(), State::Opening { .. }) {
        f.step(
            Event::Tick {
                now_us: 2_000_000_000,
            },
            &mut Live,
        );
    }
    f.step(home_button(), &mut Live);
    address_key(&mut f, Warned::RawKey);
    derived(&mut f);
    assert_eq!(f.key_text(), Some(hex.as_str()), "Address key, opened");
    f.step(home_button(), &mut Live);

    sign_message(&mut f, 0);
    let text = "Hello Kaspa!";
    type_message(&mut f, text);
    let index = tap_in(screen::zone(SCALE, false, true, screen::Target::Index).unwrap());
    let out = f.step(index, &mut Live);
    assert_eq!(out.screen, Screen::MessageConfirm, "a raw key asks at once");
    assert_eq!(f.address_text(), address);
    message_signed(&mut f);
    assert_eq!(f.state(), State::MessageResult { page: 0 });
    assert_eq!(f.address_text(), address);

    let mut key = [0u8; 40];
    let (_, version, n) = decode(address.as_bytes(), &mut key).unwrap();
    assert_eq!((version, n), (Version::PubKey, 32));
    let sig = f.signature_text();
    let signature: [u8; 64] = unhex_array(&sig[..128]);
    let hash = personal_message_hash(text.as_bytes());
    assert!(bip340::verify(
        &key[..32].try_into().unwrap(),
        &hash,
        &signature
    ));
}
