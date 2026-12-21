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

//! Signing Keys: the master key, Kaspa's and an account's, each in two text
//! forms; a raw key imported; and each wiped once its screens are left.

use super::*;

impl<'b, const N: usize> Flow<'b, N> {
    /// Signing Keys' Master, Kaspa or Account key: on to the key's two text
    /// forms, by way of the key's question, Account key's after its keypad.
    /// Refused with no seed in use or no backup; Master and Kaspa key also
    /// for an account xprv or a raw key, which have no `m`, and Account key
    /// for a raw key, which has no tree.
    pub(super) fn open_key_forms(&mut self, level: KeyLevel) {
        if !self.backed_or_refuse() {
            return;
        }
        let Some((_, slot)) = self.slots.active() else {
            return self.refuse(Refusal::NoWallet);
        };
        let has_master = has_master(slot);
        match level {
            KeyLevel::Master | KeyLevel::Kaspa if !has_master => self.refuse(Refusal::NoMaster),
            KeyLevel::Account if matches!(slot, Slot::RawKey(_)) => {
                self.refuse(Refusal::NoMaster);
            }
            KeyLevel::Master => self.state = State::KeyWarn(Warned::Master),
            KeyLevel::Kaspa => self.state = State::KeyWarn(Warned::Kaspa),
            KeyLevel::Account => {
                // The keypad opens on account 0, the one the unit signs for.
                self.pad[0] = b'0';
                self.pad_len = 1;
                self.state = State::AccountNumber;
            }
        }
    }

    /// Signing Keys' Address key: on to the address screen and its keys, by
    /// way of the key's question; a raw key's says what holds for one key
    /// with no account above it. Refused with no seed in use or no backup,
    /// as the address screen is.
    pub(super) fn open_address_key(&mut self) {
        if self.keys.is_none() {
            return self.refuse(Refusal::NoWallet);
        }
        if !self.backed_or_refuse() {
            return;
        }
        let raw = matches!(self.slots.active(), Some((_, Slot::RawKey(_))));
        self.state = State::KeyWarn(if raw { Warned::RawKey } else { Warned::Address });
    }

    /// A key's question answered: SHOW goes on to its two forms, or Address
    /// key's to the address screen; Cancel or Back returns to Signing Keys.
    /// A touch in the first [`SETTLE_US`] answers nothing.
    pub(super) fn on_key_warn(
        &mut self,
        event: Event<'_>,
        pressed_at: Option<(u16, u16)>,
        key: Warned,
    ) -> Option<Command> {
        let Event::Tap { x, y } = event else {
            return None;
        };
        if self.too_soon() {
            return None;
        }
        match tapped(pressed_at, (x, y), |x, y| dialog::target(self.scale, x, y))? {
            dialog::Target::Accept => match key {
                Warned::Master => self.state = forms(KeyLevel::Master),
                Warned::Kaspa => self.state = forms(KeyLevel::Kaspa),
                Warned::Account => self.state = forms(KeyLevel::Account),
                Warned::Address | Warned::RawKey => self.open_address(SIGNING_KEYS, true),
            },
            dialog::Target::Nav(Nav::Home) => self.state = State::Home,
            _ => self.state = SIGNING_KEYS,
        }
        None
    }

    /// Account key's keypad: up to five digits, a lone 0 replaced by the
    /// next; C clears; GO goes on to the key's question. An account past
    /// `0'` needs the master key above it, which an account xprv has not.
    pub(super) fn on_account_number(&mut self, event: Event<'_>) -> Option<Command> {
        let Event::Tap { x, y } = event else {
            return None;
        };
        match keypad::target(self.scale, x, y)? {
            keypad::Target::Nav(Nav::Home) => self.state = State::Home,
            keypad::Target::Nav(_) => self.state = SIGNING_KEYS,
            keypad::Target::Key(keypad::Key::Digit(d)) => {
                if self.pad_len == 1 && self.pad[0] == b'0' {
                    self.pad_len = 0;
                }
                if self.pad_len < INDEX_DIGITS {
                    self.pad[self.pad_len] = b'0' + d;
                    self.pad_len += 1;
                }
            }
            keypad::Target::Key(keypad::Key::Clear) => self.pad_len = 0,
            keypad::Target::Key(keypad::Key::Go) => {
                if self.pad_len > 0 {
                    let account = self.pad[..self.pad_len]
                        .iter()
                        .fold(0u32, |n, &c| n * 10 + u32::from(c - b'0'));
                    let reachable =
                        account == 0 || self.slots.active().is_some_and(|(_, s)| has_master(s));
                    if reachable {
                        self.key_account = account;
                        self.state = State::KeyWarn(Warned::Account);
                    } else {
                        self.refuse(Refusal::NoMaster);
                    }
                }
            }
        }
        None
    }

    /// The tick after a key's DERIVING is up: the key as text, in `form`.
    pub(super) fn on_kprv_deriving(
        &mut self,
        event: Event<'_>,
        level: KeyLevel,
        form: KeyForm,
    ) -> Option<Command> {
        let Event::Tick { .. } = event else {
            return None;
        };
        let account = self.key_account;
        let wallet = self.keys.as_ref().map(Keyring::wallet);
        let made = match self.slots.active() {
            Some((_, slot)) => {
                wipe::begin_depth(self.stack);
                let made = key_text(slot, wallet, level, account, form, &mut self.key_text);
                wipe::scrub_flow();
                made
            }
            None => Err(Refusal::NoWallet),
        };
        match made {
            Ok(n) => {
                self.key_len = n;
                self.state = State::Kprv { level, form };
            }
            Err(why) => self.refuse(why),
        }
        None
    }

    /// A key's text: a tap on it for its code; Back to its two forms.
    pub(super) fn on_kprv(
        &mut self,
        event: Event<'_>,
        level: KeyLevel,
        form: KeyForm,
    ) -> Option<Command> {
        let Event::Tap { x, y } = event else {
            return None;
        };
        match address_screen::target(self.scale, true, true, x, y)? {
            address_screen::Target::Nav(Nav::Home) => self.state = State::Home,
            address_screen::Target::Nav(_) => self.state = forms(level),
            address_screen::Target::Address => self.state = State::KprvQr { level, form },
            _ => {}
        }
        None
    }

    /// Import Raw Key's keyboard: hex digits, lower case as rusty-kaspa
    /// writes a key; OK at 64. Back or Home wipes the text.
    pub(super) fn on_raw_key(&mut self, event: Event<'_>) -> Option<Command> {
        let Event::Tap { x, y } = event else {
            return None;
        };
        let mode = Typing::RawKey.mode(self.typed_full());
        let key = match keyboard::target(self.scale, keyboard::HEX_PAGE, mode, x, y)? {
            keyboard::Target::Nav(nav) => {
                self.typed.clear();
                self.state = match nav {
                    Nav::Home => State::Home,
                    _ => State::Menu {
                        menu: MenuId::Import,
                        page: 0,
                    },
                };
                return None;
            }
            keyboard::Target::Chip(_) => return None,
            keyboard::Target::Key(key) => key,
        };
        match key {
            keyboard::Key::Char(c) => {
                self.typed.insert(c.to_ascii_lowercase());
            }
            // The key's address on the tick after the tap.
            keyboard::Key::Ok => return self.defer(Work::RawKey),
            _ => self.edit(key, keyboard::HEX_PAGE, |_| State::RawKey),
        }
        None
    }

    /// OK on the typed key: not a key, zero or past the curve's order is
    /// refused and the text wiped; else held and its address shown to
    /// confirm, the text kept for a typo. Read and multiplied in a frame of
    /// its own, scrubbed after.
    pub(super) fn import_raw_key(&mut self) {
        wipe::begin_depth(self.stack);
        let public = raw_key_into(self.typed.as_bytes(), &mut self.raw_key);
        wipe::scrub_flow();
        let Some(public) = public else {
            self.typed.clear();
            return self.refuse(Refusal::NotAKey);
        };
        self.address_of(&public);
        self.state = State::RawKeyConfirm;
    }

    /// The key's address answered: IMPORT stores and uses it; Cancel or Back
    /// returns to the text; Home drops it. A touch in the first
    /// [`SETTLE_US`] answers nothing.
    pub(super) fn on_raw_key_confirm(
        &mut self,
        event: Event<'_>,
        pressed_at: Option<(u16, u16)>,
    ) -> Option<Command> {
        let Event::Tap { x, y } = event else {
            return None;
        };
        if self.too_soon() {
            return None;
        }
        let answer = tapped(pressed_at, (x, y), |x, y| dialog::target(self.scale, x, y))?;
        let key = self.take_raw_key();
        // The key's address was up for this question alone: its text goes
        // with its length, whichever way the question is left.
        wipe::wipe(&mut self.addr_text);
        self.addr_len = 0;
        match answer {
            dialog::Target::Accept => {
                self.typed.clear();
                if let Some(key) = key {
                    self.store_raw_key(key);
                }
            }
            dialog::Target::Nav(Nav::Home) => {
                self.typed.clear();
                self.state = State::Home;
            }
            _ => self.state = State::RawKey,
        }
        None
    }

    /// A raw key into a slot and in use, as a seed is.
    pub(super) fn store_raw_key(&mut self, key: RawKey) {
        match self.slots.store(Slot::RawKey(key)) {
            Ok(index) => self.use_slot_always(index),
            Err(SlotError::Full) => self.refuse(Refusal::SlotsFull),
            Err(_) => self.refuse(Refusal::NotOpened),
        }
    }

    /// Whether a Signing Keys screen is up, the ones its key is held for.
    pub(super) const fn showing_key(&self) -> bool {
        match self.state {
            State::Kprv { .. } | State::KprvQr { .. } => true,
            State::Address | State::AddressQr | State::AddressIndex => self.addr_key,
            _ => false,
        }
    }

    /// Wipe Signing Keys' key once none of its screens is up, and Import Raw
    /// Key's once its address is not asked: one check after every step, not
    /// one per way out.
    pub(super) fn keep_key(&mut self) {
        if self.key_len > 0 && !self.showing_key() {
            wipe::wipe(&mut self.key_text);
            self.key_len = 0;
        }
        if self.state != State::RawKeyConfirm {
            self.raw_key = None;
        }
    }

    /// Whether any of a Signing Keys key's text is still held, whatever
    /// screen is up, for the tests: [`Flow::key_text`] answers only on a
    /// key's own screens.
    pub fn keeps_key(&self) -> bool {
        self.key_len != 0 || self.key_text.iter().any(|&b| b != 0)
    }

    /// Signing Keys' key on the screen, as text, for drawing; never in a
    /// [`Screen`].
    pub fn key_text(&self) -> Option<&str> {
        if !self.showing_key() || self.key_len == 0 {
            return None;
        }
        core::str::from_utf8(&self.key_text[..self.key_len]).ok()
    }

    /// Signing Keys' key as a code, for drawing it. The code wipes itself
    /// when dropped.
    pub fn key_code(&self) -> Option<kassigner_qr::encode::QrMatrix> {
        kassigner_qr::encode::encode(self.key_text()?.as_bytes()).ok()
    }
}

/// A typed raw key into `held`, returning its public key; `None`, nothing
/// held, if it is not a valid key. Multiplied twice (checked by
/// `RawKey::new`, then its address) and its bytes wiped, in a frame of its
/// own so what the arithmetic leaves is below the caller for the scrub. The
/// key goes into `held` directly, never through the caller's frame.
#[inline(never)]
pub(super) fn raw_key_into(typed: &[u8], held: &mut Option<RawKey>) -> Option<[u8; 32]> {
    let mut bytes = [0u8; PRIVATE_KEY_SIZE];
    let read = crate::text::read_hex(typed, &mut bytes);
    let key = if read { RawKey::new(&bytes).ok() } else { None };
    let public = key
        .as_ref()
        .and_then(|_| kassigner_crypto::sign::public_key(&bytes).ok());
    wipe::wipe(&mut bytes);
    let public = public?;
    *held = key;
    Some(public)
}

/// Signing Keys, where a key's question and Account key's keypad go back
/// to; a key's text goes back to its two forms ([`forms`]).
const SIGNING_KEYS: State = State::Menu {
    menu: MenuId::SigningKeys,
    page: 0,
};

/// The menu of a key's two text forms.
const fn forms(level: KeyLevel) -> State {
    State::Menu {
        menu: level.menu(),
        page: 0,
    }
}

/// Whether a slot has a master key `m`: words, or a master xprv.
fn has_master(slot: &Slot) -> bool {
    match slot {
        Slot::Mnemonic { .. } => true,
        Slot::Xprv(k) => k.depth() == 0,
        Slot::RawKey(_) | Slot::Empty => false,
    }
}

/// A slot's master key `m`, from the words (the BIP39 stretch) or a master
/// xprv; an account xprv and a raw key have none.
fn master_key(slot: &Slot) -> Result<ExtendedPrivateKey, Refusal> {
    match slot {
        Slot::Mnemonic {
            mnemonic,
            passphrase,
        } => master_of(mnemonic, passphrase.as_str()),
        Slot::Xprv(k) if k.depth() == 0 => Ok(k.clone()),
        _ => Err(Refusal::NoMaster),
    }
}

/// A Signing Keys key's text into `out`, in `form`, returning its length:
/// the master key `m`; Kaspa's, `m/44'/111111'`; or account `n'` under it.
/// Account `0'` is the wallet's own node, with the origin it was loaded
/// with (an account xprv keeps the parent fingerprint it came with); any
/// other is derived from `m`. A frame of its own, for the scrub.
#[inline(never)]
pub(super) fn key_text(
    slot: &Slot,
    wallet: Option<&Wallet>,
    level: KeyLevel,
    account: u32,
    form: KeyForm,
    out: &mut [u8; XPRV_TEXT_MAX],
) -> Result<usize, Refusal> {
    let under = |path: &[ChildNumber]| {
        master_key(slot)?
            .derive_path(path)
            .map_err(|_| Refusal::NotDerived)
    };
    let key = match (level, wallet) {
        (KeyLevel::Master, _) => master_key(slot)?,
        (KeyLevel::Kaspa, _) => under(&SINGLE_ACCOUNT[..ACCOUNT_LEVELS - 1])?,
        (KeyLevel::Account, Some(Wallet::Hd { single, .. })) if account == 0 => single.clone(),
        (KeyLevel::Account, _) => under(&single_account(account))?,
    };
    key.to_text(form.prefix(), out)
        .map_err(|_| Refusal::NotDerived)
}
