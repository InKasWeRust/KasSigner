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

//! Settings' SD Card jobs, against a card in memory: the same code every
//! unit runs inside its card's session.

use kassigner_fat32::block::{BlockDevice, Error as BlockError, Memory, BLOCK_SIZE};
use kassigner_fat32::fat32::{
    create_file, do_format_fat32, find_file_in_root, lfn_checksum, list_root_dir, mount_fat32,
    read_fat_entry, read_file,
};
use kassigner_fw::card::{self, Error, Job, Kind, Outcome, Request, TEST_DATA, TEST_NAME};

type Card = Memory<Vec<[u8; BLOCK_SIZE]>>;

/// A blank card of 64 MB, the smallest the formatter takes happily.
fn blank() -> Card {
    Memory::new(vec![[0u8; BLOCK_SIZE]; 128 * 1024])
}

/// A card this code formatted.
fn formatted() -> Card {
    let mut c = blank();
    do_format_fat32(&mut c).expect("format");
    c
}

/// Entries in the root.
fn files(c: &mut Card) -> u32 {
    let info = mount_fat32(c).expect("mount");
    let mut n = 0;
    list_root_dir(c, &info, |_| {
        n += 1;
        true
    })
    .expect("list");
    n
}

/// A request that names nothing and holds nothing, for the jobs that need
/// neither.
fn none() -> Request<'static> {
    Request {
        name: [b' '; 11],
        file: Box::leak(Box::new([0u8; 0])),
        len: 0,
        replace: false,
        names: Box::leak(Box::new([[0u8; 11]; 0])),
        long: &mut [],
    }
}

/// A card that keeps nothing written to it, and says nothing: every write
/// succeeds and the block reads back as it was.
struct Forgetful(Card);

impl BlockDevice for Forgetful {
    fn blocks(&self) -> u32 {
        self.0.blocks()
    }
    fn read(&mut self, block: u32, buf: &mut [u8; BLOCK_SIZE]) -> Result<(), BlockError> {
        self.0.read(block, buf)
    }
    fn write(&mut self, _: u32, _: &[u8; BLOCK_SIZE]) -> Result<(), BlockError> {
        Ok(())
    }
}

/// A probe touches nothing and says what the board found.
#[test]
fn a_probe_reports_the_kind() {
    let mut c = blank();
    assert_eq!(
        card::run(Job::Probe, Kind::SdV2High, &mut c, &mut none()),
        Outcome::Present(Kind::SdV2High)
    );
    assert!(Outcome::Present(Kind::SdV1).ok());
    assert_eq!(Kind::SdV2High.label(), "SDHC (High Capacity)");
    assert_eq!(Kind::SdV2Standard.label(), "SD v2 (Standard)");
    assert_eq!(Kind::SdV1.label(), "SD v1");
}

/// **The test writes, reads back, matches and cleans up**: 34 bytes, the
/// root counted with it there, nothing left behind.
#[test]
fn the_test_passes_on_a_formatted_card_and_leaves_it_as_it_was() {
    let mut c = formatted();
    assert_eq!(
        card::run(Job::Test, Kind::SdV2High, &mut c, &mut none()),
        Outcome::Tested {
            bytes: TEST_DATA.len(),
            files: 1
        }
    );
    assert_eq!(TEST_DATA.len(), 34, "v1.0.7's test data");
    assert_eq!(files(&mut c), 0, "the test file is deleted");

    // The person's files are counted and left alone.
    let info = mount_fat32(&mut c).unwrap();
    create_file(&mut c, &info, b"KEEP    TXT", b"theirs").unwrap();
    assert_eq!(
        card::test(&mut c),
        Ok((TEST_DATA.len(), 2)),
        "theirs and the test's"
    );
    let info = mount_fat32(&mut c).unwrap();
    let (entry, _, _) = find_file_in_root(&mut c, &info, b"KEEP    TXT").unwrap();
    let mut back = [0u8; BLOCK_SIZE];
    let n = read_file(&mut c, &info, &entry, &mut back).unwrap();
    assert_eq!(&back[..n], b"theirs");
    assert_eq!(files(&mut c), 1);
}

/// A `KSRWTEST.TMP` left by a test that failed half way is replaced, not
/// doubled.
#[test]
fn a_test_file_left_behind_is_replaced() {
    let mut c = formatted();
    let info = mount_fat32(&mut c).unwrap();
    create_file(
        &mut c,
        &info,
        &TEST_NAME,
        b"an older one, longer than the new",
    )
    .unwrap();
    assert_eq!(card::test(&mut c), Ok((TEST_DATA.len(), 1)));
    assert_eq!(files(&mut c), 0);
}

/// A card that is not FAT32 fails the test in the filesystem's words.
#[test]
fn the_test_fails_on_a_card_that_is_not_fat32() {
    let mut c = blank();
    match card::run(Job::Test, Kind::SdV2High, &mut c, &mut none()) {
        Outcome::Failed(Error::Filesystem(why)) => assert!(!why.is_empty()),
        other => panic!("{other:?}"),
    }
}

/// A card pulled out is a device failure, and says so.
#[test]
fn a_card_that_is_gone_fails_as_gone() {
    let mut c = formatted();
    c.present = false;
    let out = card::run(Job::Test, Kind::SdV2High, &mut c, &mut none());
    assert_eq!(out, Outcome::Failed(Error::Device(BlockError::NotPresent)));
    assert!(!out.ok());
    assert_eq!(
        Error::Device(BlockError::NotPresent).describe(),
        card::NO_CARD
    );
}

/// The format leaves a card that mounts and passes the test.
#[test]
fn a_formatted_card_mounts_and_tests() {
    let mut c = blank();
    assert_eq!(
        card::run(Job::Format, Kind::SdV2High, &mut c, &mut none()),
        Outcome::Formatted
    );
    assert!(mount_fat32(&mut c).is_ok());
    assert!(matches!(card::test(&mut c), Ok((34, 1))));
}

/// A card that keeps nothing fails the format, in the formatter's words.
#[test]
fn a_card_that_keeps_nothing_fails_the_format() {
    let mut c = Forgetful(blank());
    match card::run(Job::Format, Kind::SdV2High, &mut c, &mut none()) {
        Outcome::Failed(Error::Filesystem(why)) => assert!(why.starts_with("Verify"), "{why}"),
        other => panic!("{other:?}"),
    }
}

/// Every failure has a line to say it with.
#[test]
fn every_failure_says_why() {
    for e in [
        Error::Device(BlockError::NotPresent),
        Error::Device(BlockError::Io),
        Error::Device(BlockError::OutOfRange {
            block: 1,
            blocks: 1,
        }),
        Error::Device(BlockError::Unaligned { len: 1 }),
        Error::Filesystem("Disk full"),
        Error::Size,
        Error::ReadBack,
        Error::Data,
    ] {
        assert!(!e.describe().is_empty(), "{e:?}");
    }
}

/// A request for the next name of `letters` and `ext`'s form.
fn pattern(letters: &[u8], ext: &[u8; 3]) -> Request<'static> {
    Request {
        name: card::name83(letters, ext),
        ..none()
    }
}

/// **A file's name.** The next is one past the highest of the request's
/// form (`SDnnnn.KAS` for a backup, `KPnnnn.TXT` for a kpub, `KMnnnn.K45`
/// for a cosigner's), names in other forms not counting; a name typed is
/// upper case, letters and digits, eight at most.
#[test]
fn backup_names_number_on_and_read_back() {
    let mut c = formatted();
    let backups = || pattern(b"SD", &card::BACKUP_EXT);
    assert_eq!(
        card::run(Job::NextName, Kind::SdV2High, &mut c, &mut backups()),
        Outcome::NextName(1)
    );
    let info = mount_fat32(&mut c).unwrap();
    for name in [
        b"SD0007  KAS",
        b"SD0003  KAS",
        b"SD0099  TXT",
        b"SDX001  KAS",
        b"MINE    KAS",
        b"KP0004  TXT",
        b"KM0002  TXT",
    ] {
        create_file(&mut c, &info, name, b"x").unwrap();
    }
    assert_eq!(
        card::run(Job::NextName, Kind::SdV2High, &mut c, &mut backups()),
        Outcome::NextName(8)
    );
    assert_eq!(
        card::run(
            Job::NextName,
            Kind::SdV2High,
            &mut c,
            &mut pattern(b"KP", b"TXT")
        ),
        Outcome::NextName(5),
        "a kpub's own numbers"
    );
    assert_eq!(
        card::run(
            Job::NextName,
            Kind::SdV2High,
            &mut c,
            &mut pattern(b"KM", &card::COSIGNER_EXT)
        ),
        Outcome::NextName(1),
        "a cosigner key's, a .TXT not among them"
    );

    assert_eq!(
        &card::name83(b"my-Seed_2026", &card::BACKUP_EXT),
        b"MYSEED20KAS"
    );
    assert_eq!(&card::name83(b"sd0008", &card::BACKUP_EXT), b"SD0008  KAS");
    let mut shown = [0u8; 12];
    let n = card::shown_name(b"SD0008  KAS", &mut shown);
    assert_eq!(&shown[..n], b"SD0008.KAS");
    assert_eq!(
        format!("{:?}", card::FileName(*b"SD0008  KAS")),
        "SD0008.KAS",
        "the console prints the name, not its bytes"
    );
}

/// **A backup is written, found, and written again over itself.**
#[test]
fn a_backup_is_written_and_found() {
    let mut c = formatted();
    let name = card::name83(b"SD0001", &card::BACKUP_EXT);
    let mut file = *b"sealed bytes";
    let mut no_names = [[0u8; 11]; 0];
    let mut ask = Request {
        name,
        file: &mut file,
        len: 12,
        replace: false,
        names: &mut no_names,
        long: &mut [],
    };
    assert_eq!(
        card::run(Job::Exists, Kind::SdV2High, &mut c, &mut ask),
        Outcome::Exists(false)
    );
    assert_eq!(
        card::run(Job::Write, Kind::SdV2High, &mut c, &mut ask),
        Outcome::Written
    );
    assert_eq!(
        card::run(Job::Exists, Kind::SdV2High, &mut c, &mut ask),
        Outcome::Exists(true)
    );
    let mut other = *b"other";
    let mut no_names = [[0u8; 11]; 0];
    let mut again = Request {
        name,
        file: &mut other,
        len: 5,
        replace: true,
        names: &mut no_names,
        long: &mut [],
    };
    assert_eq!(
        card::run(Job::Write, Kind::SdV2High, &mut c, &mut again),
        Outcome::Written
    );
    assert_eq!(files(&mut c), 1, "replaced, not doubled");
    let info = mount_fat32(&mut c).unwrap();
    let (entry, _, _) = find_file_in_root(&mut c, &info, &name).unwrap();
    let mut back = [0u8; BLOCK_SIZE];
    let n = read_file(&mut c, &info, &entry, &mut back).unwrap();
    assert_eq!(&back[..n], b"other");
    c.present = false;
    assert_eq!(
        card::run(Job::Write, Kind::SdV2High, &mut c, &mut again),
        Outcome::Failed(Error::Device(BlockError::NotPresent))
    );
}

/// A seed backup as a device seals it, under `password`.
fn sealed_backup(password: &[u8]) -> Vec<u8> {
    use kassigner_crypto::backup::{seal_slot, FILE_MAX};
    use kassigner_crypto::container::SealKdf;
    use kassigner_crypto::slot::Slot;
    let words = kassigner_crypto::bip39::from_entropy(&[7u8; 16]).unwrap();
    let slot = Slot::mnemonic(words, b"").unwrap();
    let mut out = [0u8; FILE_MAX];
    let n = seal_slot(
        &slot,
        password,
        &[1; 16],
        &[2; 12],
        SealKdf::Pbkdf2Sha256,
        &mut out,
    )
    .unwrap();
    out[..n].to_vec()
}

/// **The list is the backups, and only them.** A `.KAS` that is a sealed
/// seed is listed; one that is not a container, one too large to be a
/// backup, and a backup under another extension are not; past the list's
/// room, the rest are counted. Read gives a listed file back whole.
#[test]
fn the_list_is_the_backups_and_read_gives_one_back() {
    let mut c = formatted();
    let info = mount_fat32(&mut c).unwrap();
    let backup = sealed_backup(b"Correct-Horse-9");
    create_file(&mut c, &info, b"SD0001  KAS", &backup).unwrap();
    create_file(&mut c, &info, b"MINE    KAS", &backup).unwrap();
    create_file(&mut c, &info, b"JUNK    KAS", b"not a container").unwrap();
    create_file(&mut c, &info, b"BIG     KAS", &vec![0u8; 2000]).unwrap();
    create_file(&mut c, &info, b"SD0002  TXT", &backup).unwrap();

    let mut file = [0u8; 600];
    let mut names = [[0u8; 11]; 8];
    let mut ask = Request {
        name: card::name83(b"", &card::BACKUP_EXT),
        file: &mut file,
        len: 0,
        replace: false,
        names: &mut names,
        long: &mut [],
    };
    assert_eq!(
        card::run(Job::List, Kind::SdV2High, &mut c, &mut ask),
        Outcome::Listed { count: 2, extra: 0 }
    );
    let mut listed = [ask.names[0], ask.names[1]];
    listed.sort();
    assert_eq!(listed, [*b"MINE    KAS", *b"SD0001  KAS"]);

    // Room for one: the other backup is counted; JUNK is no backup and BIG
    // too large to be one, so neither is.
    let mut one = [[0u8; 11]; 1];
    let mut small = Request {
        name: card::name83(b"", &card::BACKUP_EXT),
        file: &mut file,
        len: 0,
        replace: false,
        names: &mut one,
        long: &mut [],
    };
    assert_eq!(
        card::run(Job::List, Kind::SdV2High, &mut c, &mut small),
        Outcome::Listed { count: 1, extra: 1 }
    );

    let mut back = [0u8; 600];
    let mut names = [[0u8; 11]; 0];
    let mut read = Request {
        name: *b"SD0001  KAS",
        file: &mut back,
        len: 0,
        replace: false,
        names: &mut names,
        long: &mut [],
    };
    assert_eq!(
        card::run(Job::Read, Kind::SdV2High, &mut c, &mut read),
        Outcome::Read(backup.len())
    );
    assert_eq!(&read.file[..backup.len()], &backup[..]);
}

/// **Files that are not backups do not push the backups off the list.**
/// Seventy small `.KAS` files of junk ahead of three backups, more than the
/// list's room: the three are listed, and "+N" counts backups only.
#[test]
fn junk_ahead_of_the_backups_does_not_hide_them() {
    let mut c = formatted();
    let info = mount_fat32(&mut c).unwrap();
    let backup = sealed_backup(b"Correct-Horse-9");
    for i in 0..70u32 {
        let mut name = *b"JUNK0000KAS";
        name[4..8].copy_from_slice(format!("{i:04}").as_bytes());
        create_file(&mut c, &info, &name, b"not a container").unwrap();
    }
    for name in [b"SD0001  KAS", b"SD0002  KAS", b"SD0003  KAS"] {
        create_file(&mut c, &info, name, &backup).unwrap();
    }

    let mut file = [0u8; 600];
    let mut names = [[0u8; 11]; 64];
    let mut ask = Request {
        name: card::name83(b"", &card::BACKUP_EXT),
        file: &mut file,
        len: 0,
        replace: false,
        names: &mut names,
        long: &mut [],
    };
    assert_eq!(
        card::run(Job::List, Kind::SdV2High, &mut c, &mut ask),
        Outcome::Listed { count: 3, extra: 0 }
    );
    assert_eq!(
        ask.names[..3],
        [*b"SD0001  KAS", *b"SD0002  KAS", *b"SD0003  KAS"]
    );

    // Room for two: the third backup is the one counted, none of the junk.
    let mut two = [[0u8; 11]; 2];
    let mut small = Request {
        name: card::name83(b"", &card::BACKUP_EXT),
        file: &mut file,
        len: 0,
        replace: false,
        names: &mut two,
        long: &mut [],
    };
    assert_eq!(
        card::run(Job::List, Kind::SdV2High, &mut c, &mut small),
        Outcome::Listed { count: 2, extra: 1 }
    );
}

/// **The kpub files, listed apart from the backups.** With `.TXT` asked
/// for: a kpub's text, and a file sealed under the KSPT purpose as v1.0.7
/// sealed a kpub; not a `.TXT` that is neither, nor a backup.
#[test]
fn the_kpub_files_are_listed() {
    use kassigner_crypto::container::{seal, SealKdf};
    use kassigner_protocol::container::Purpose;
    let mut c = formatted();
    let info = mount_fat32(&mut c).unwrap();
    let kpub = b"kpub2J937qL9n85s7HrhYyYYdMkzq1kaMiAf9PAcJzRW3jV7NgntNfGGrNgut7ZxcVrJqH42BCT2WyjfnxJh3SBDjLhXHe3UC2RJUu5tcjsViuK";
    create_file(&mut c, &info, b"KP0001  TXT", kpub).unwrap();
    let mut sealed = [0u8; 512];
    let n = seal(
        Purpose::Kspt,
        kpub,
        b"Correct-Horse-9",
        &[1; 16],
        &[2; 12],
        SealKdf::Pbkdf2Sha256,
        &mut sealed,
    )
    .unwrap();
    create_file(&mut c, &info, b"KP0002  TXT", &sealed[..n]).unwrap();
    create_file(&mut c, &info, b"NOTES   TXT", b"hello").unwrap();
    create_file(&mut c, &info, b"KP0003  KAS", kpub).unwrap();
    let mut names = [[0u8; 11]; 8];
    let mut ask = Request {
        name: card::name83(b"", b"TXT"),
        file: Box::leak(Box::new([0u8; 0])),
        len: 0,
        replace: false,
        names: &mut names,
        long: &mut [],
    };
    assert_eq!(
        card::run(Job::List, Kind::SdV2High, &mut c, &mut ask),
        Outcome::Listed { count: 2, extra: 0 }
    );
    let mut listed = names[..2].to_vec();
    listed.sort();
    assert_eq!(listed, [*b"KP0001  TXT", *b"KP0002  TXT"]);
}

/// **A job through [`card::Alive`] reads and writes the card as it would
/// bare, and says it is alive on every transfer**, so a long job keeps the
/// watchdog fed. A format through it leaves a card that mounts; a write and
/// a read back return the file's bytes.
#[test]
fn a_job_through_alive_is_the_same_job_and_says_so() {
    let mut card = blank();
    let calls = std::cell::Cell::new(0u32);
    let mut alive = || calls.set(calls.get() + 1);
    let mut fed = card::Alive::new(&mut card, &mut alive);
    assert_eq!(fed.blocks(), 128 * 1024);
    let mut req = none();
    assert_eq!(
        card::run(Job::Format, Kind::SdV2High, &mut fed, &mut req),
        Outcome::Formatted
    );
    let formatting = calls.get();
    assert!(
        formatting > 100,
        "every transfer of the format: {formatting}"
    );
    assert_eq!(files(&mut card), 0, "the card mounts, empty");

    let data = b"alive and well".repeat(100);
    let mut fed = card::Alive::new(&mut card, &mut alive);
    let info = mount_fat32(&mut fed).expect("mount");
    create_file(&mut fed, &info, b"ALIVE   TXT", &data).expect("write");
    let (entry, ..) = find_file_in_root(&mut fed, &info, b"ALIVE   TXT").expect("find");
    let mut back = vec![0u8; data.len()];
    assert_eq!(
        read_file(&mut fed, &info, &entry, &mut back),
        Ok(data.len())
    );
    assert!(back == data);
    assert!(
        calls.get() > formatting,
        "the write and the read said so too"
    );
}

/// A card that takes its time over every block, on a clock of its own.
struct Slow<'a> {
    card: Card,
    /// The clock, in milliseconds.
    clock: &'a std::cell::Cell<u64>,
    read_ms: u64,
    write_ms: u64,
}

impl BlockDevice for Slow<'_> {
    fn blocks(&self) -> u32 {
        self.card.blocks()
    }
    fn read(&mut self, block: u32, buf: &mut [u8; BLOCK_SIZE]) -> Result<(), BlockError> {
        self.clock.set(self.clock.get() + self.read_ms);
        self.card.read(block, buf)
    }
    fn write(&mut self, block: u32, data: &[u8; BLOCK_SIZE]) -> Result<(), BlockError> {
        self.clock.set(self.clock.get() + self.write_ms);
        self.card.write(block, data)
    }
}

/// **A slow card does not outlast the watchdog**: however many blocks a
/// transfer has, [`card::Alive`] says it is alive well within the signer's 60
/// seconds, with each block written in 950 ms and read in 490, just under
/// what the M5's driver waits. The card holds, and gives back, what it would
/// without it.
#[test]
fn a_slow_card_does_not_outlast_the_watchdog() {
    for blocks in [1usize, 31, 32, 33, 64, 127, 128, 200] {
        let data: Vec<u8> = (0..blocks * BLOCK_SIZE)
            .map(|i| (i / BLOCK_SIZE * 7 + i % 251) as u8)
            .collect();
        let mut bare = blank();
        bare.write_many(1000, &data).expect("bare");

        let clock = std::cell::Cell::new(0u64);
        let (last, longest) = (std::cell::Cell::new(0u64), std::cell::Cell::new(0u64));
        let lap = || {
            longest.set(longest.get().max(clock.get() - last.get()));
            last.set(clock.get());
        };
        let mut slow = Slow {
            card: blank(),
            clock: &clock,
            read_ms: 490,
            write_ms: 950,
        };
        let mut alive = lap;
        let mut fed = card::Alive::new(&mut slow, &mut alive);
        fed.write_many(1000, &data).expect("write");
        lap();
        assert!(longest.replace(0) < 35_000, "{blocks} blocks written");
        let mut alive = lap;
        let mut fed = card::Alive::new(&mut slow, &mut alive);
        let mut back = vec![0u8; data.len()];
        fed.read_many(1000, &mut back).expect("read");
        lap();
        assert!(longest.get() < 35_000, "{blocks} blocks read");
        assert!(back == data, "{blocks} blocks read back");
        // The whole neighbourhood, a block each side included.
        let around = |card: &mut Card| {
            let mut all = vec![0u8; (blocks + 2) * BLOCK_SIZE];
            card.read_many(999, &mut all).expect("look");
            all
        };
        assert!(around(&mut slow.card) == around(&mut bare), "{blocks}");
    }
}

/// **A transfer the card fails half way says so, and stops there**, whichever
/// part it fails in: nothing after the block that failed reaches the card.
#[test]
fn a_transfer_that_fails_half_way_is_an_error() {
    /// A card that fails at one block, noting the last one asked.
    struct FailsAt(u32, u32);
    impl BlockDevice for FailsAt {
        fn blocks(&self) -> u32 {
            0
        }
        fn read(&mut self, block: u32, _: &mut [u8; BLOCK_SIZE]) -> Result<(), BlockError> {
            self.1 = block;
            if block == self.0 {
                return Err(BlockError::Io);
            }
            Ok(())
        }
        fn write(&mut self, block: u32, _: &[u8; BLOCK_SIZE]) -> Result<(), BlockError> {
            self.read(block, &mut [0; BLOCK_SIZE])
        }
    }
    let mut buf = vec![0u8; 100 * BLOCK_SIZE];
    let mut alive = || ();
    for bad in [500, 531, 532, 563, 599] {
        let mut card = FailsAt(bad, 0);
        let mut fed = card::Alive::new(&mut card, &mut alive);
        assert_eq!(fed.write_many(500, &buf), Err(BlockError::Io), "{bad}");
        assert_eq!(card.1, bad);
        let mut fed = card::Alive::new(&mut card, &mut alive);
        assert_eq!(fed.read_many(500, &mut buf), Err(BlockError::Io), "{bad}");
        assert_eq!(card.1, bad);
    }
}

/// A transfer refused before is refused still, and whole: one that is not
/// whole blocks, one past the card's end, with nothing of it written, and one
/// past the last block number on a card whose size is not known.
#[test]
fn alive_refuses_what_the_card_would() {
    let mut card = blank();
    let end = card.blocks();
    let mut alive = || ();
    let mut fed = card::Alive::new(&mut card, &mut alive);
    let mut buf = vec![0xA5u8; 40 * BLOCK_SIZE];
    for len in [0, 1, 40 * BLOCK_SIZE - 1] {
        let refused = Err(BlockError::Unaligned { len });
        assert_eq!(fed.write_many(0, &buf[..len]), refused);
        assert_eq!(fed.read_many(0, &mut buf[..len]), refused);
    }
    let block = end - 33;
    let refused = Err(BlockError::OutOfRange { block, blocks: end });
    assert_eq!(fed.write_many(block, &buf), refused);
    assert_eq!(fed.read_many(block, &mut buf), refused);
    let mut first = [0u8; BLOCK_SIZE];
    card.read(block, &mut first).expect("read");
    assert_eq!(first, [0; BLOCK_SIZE], "nothing of it was written");

    /// A card whose size is not known, which counts what reaches it.
    struct Unsized(u32);
    impl BlockDevice for Unsized {
        fn blocks(&self) -> u32 {
            0
        }
        fn read(&mut self, _: u32, _: &mut [u8; BLOCK_SIZE]) -> Result<(), BlockError> {
            Ok(())
        }
        fn write(&mut self, _: u32, _: &[u8; BLOCK_SIZE]) -> Result<(), BlockError> {
            Ok(())
        }
        fn read_many(&mut self, _: u32, _: &mut [u8]) -> Result<(), BlockError> {
            self.0 += 1;
            Ok(())
        }
        fn write_many(&mut self, _: u32, _: &[u8]) -> Result<(), BlockError> {
            self.0 += 1;
            Ok(())
        }
    }
    let mut unsized_card = Unsized(0);
    let mut fed = card::Alive::new(&mut unsized_card, &mut alive);
    let block = u32::MAX - 38;
    let refused = Err(BlockError::OutOfRange { block, blocks: 0 });
    assert_eq!(fed.write_many(block, &buf), refused);
    assert_eq!(fed.read_many(block, &mut buf), refused);
    // One block lower ends on the last number there is.
    assert_eq!(fed.write_many(block - 1, &buf), Ok(()));
    assert_eq!(unsized_card.0, 2, "only that one reached the card, in two");
}

/// A card that keeps every write, but changes the first byte of a block
/// starting with `marked`, as a worn or counterfeit card might.
struct Garbles {
    card: Card,
    marked: &'static [u8],
}

impl BlockDevice for Garbles {
    fn blocks(&self) -> u32 {
        self.card.blocks()
    }
    fn read(&mut self, block: u32, buf: &mut [u8; BLOCK_SIZE]) -> Result<(), BlockError> {
        self.card.read(block, buf)
    }
    fn write(&mut self, block: u32, data: &[u8; BLOCK_SIZE]) -> Result<(), BlockError> {
        let mut kept = *data;
        if data.starts_with(self.marked) {
            kept[0] ^= 0x01;
        }
        self.card.write(block, &kept)
    }
}

/// **A save that reads back other bytes is not saved.** Every save is read
/// back and compared: a card that changes a byte fails the save as "Data
/// mismatch"; one that keeps it is saved.
#[test]
fn a_save_that_reads_back_other_bytes_is_not_saved() {
    let backup = sealed_backup(b"Correct-Horse-9");
    let marked: &'static [u8] = Box::leak(backup[..8].to_vec().into_boxed_slice());
    let mut c = Garbles {
        card: formatted(),
        marked,
    };
    let mut file = backup.clone();
    let mut no_names = [[0u8; 11]; 0];
    let mut save = Request {
        name: card::name83(b"SD0001", &card::BACKUP_EXT),
        len: file.len(),
        file: &mut file,
        replace: false,
        names: &mut no_names,
        long: &mut [],
    };
    let outcome = card::run(Job::Write, Kind::SdV2High, &mut c, &mut save);
    assert_eq!(outcome, Outcome::Failed(Error::Data));
    assert_eq!(Error::Data.describe(), "Data mismatch");

    let mut kept = formatted();
    assert_eq!(
        card::run(Job::Write, Kind::SdV2High, &mut kept, &mut save),
        Outcome::Written
    );
}

/// **A save over a backup that reads back other bytes keeps the old
/// backup.** The new file is read back before the name is moved to it: on a
/// card that changes a byte the save fails as "Data mismatch" and the
/// backup that was there still reads whole, where it used to be gone.
#[test]
fn a_save_over_a_backup_that_reads_back_other_bytes_keeps_the_old_one() {
    let old = sealed_backup(b"Correct-Horse-9");
    let new = sealed_backup(b"Another-Horse-10");
    assert_ne!(old, new);
    let name = card::name83(b"SD0001", &card::BACKUP_EXT);
    let mut no_names = [[0u8; 11]; 0];

    // The old backup, on a card that keeps its bytes.
    let mut kept = formatted();
    let mut file = old.clone();
    let mut save = Request {
        name,
        len: file.len(),
        file: &mut file,
        replace: false,
        names: &mut no_names,
        long: &mut [],
    };
    assert_eq!(
        card::run(Job::Write, Kind::SdV2High, &mut kept, &mut save),
        Outcome::Written
    );

    // The card starts changing a byte: the save over it fails.
    let marked: &'static [u8] = Box::leak(new[..8].to_vec().into_boxed_slice());
    let mut c = Garbles { card: kept, marked };
    let mut file = new.clone();
    let mut save = Request {
        name,
        len: file.len(),
        file: &mut file,
        replace: true,
        names: &mut no_names,
        long: &mut [],
    };
    assert_eq!(
        card::run(Job::Write, Kind::SdV2High, &mut c, &mut save),
        Outcome::Failed(Error::Data)
    );

    // The old backup is still the file of that name, whole.
    let info = mount_fat32(&mut c).expect("mount");
    let (entry, _, _) = find_file_in_root(&mut c, &info, &name).expect("still there");
    let mut back = vec![0u8; entry.file_size as usize];
    let n = read_file(&mut c, &info, &entry, &mut back).expect("reads");
    assert_eq!(&back[..n], &old[..]);
}

/// **The backup list walks the root once**, so its reads do not grow with
/// the square of the files. Two hundred small `.KAS` files: each root sector
/// is read once, and the list is right.
#[test]
fn the_backup_list_walks_the_root_once() {
    /// The card, counting reads by block.
    struct Counted(Card, std::collections::HashMap<u32, usize>);
    impl BlockDevice for Counted {
        fn blocks(&self) -> u32 {
            self.0.blocks()
        }
        fn read(&mut self, block: u32, buf: &mut [u8; BLOCK_SIZE]) -> Result<(), BlockError> {
            *self.1.entry(block).or_insert(0) += 1;
            self.0.read(block, buf)
        }
        fn write(&mut self, block: u32, data: &[u8; BLOCK_SIZE]) -> Result<(), BlockError> {
            self.0.write(block, data)
        }
    }

    let mut c = formatted();
    let info = mount_fat32(&mut c).unwrap();
    let backup = sealed_backup(b"Correct-Horse-9");
    for i in 0..200u32 {
        let name: [u8; 11] = format!("J{i:04}   KAS").as_bytes().try_into().unwrap();
        create_file(&mut c, &info, &name, b"not a container").unwrap();
    }
    create_file(&mut c, &info, b"SD0001  KAS", &backup).unwrap();

    let mut root = Vec::new();
    let mut cluster = info.root_cluster;
    loop {
        for s in 0..u32::from(info.sectors_per_cluster) {
            root.push(info.cluster_to_sector(cluster) + s);
        }
        match read_fat_entry(&mut c, &info, cluster).unwrap() {
            next if next >= 0x0FFF_FFF8 => break,
            next => cluster = next,
        }
    }

    let mut c = Counted(c, std::collections::HashMap::new());
    let mut file = [0u8; 600];
    let mut names = [[0u8; 11]; 8];
    let mut ask = Request {
        name: card::name83(b"", &card::BACKUP_EXT),
        file: &mut file,
        len: 0,
        replace: false,
        names: &mut names,
        long: &mut [],
    };
    assert_eq!(
        card::run(Job::List, Kind::SdV2High, &mut c, &mut ask),
        Outcome::Listed { count: 1, extra: 0 }
    );
    assert_eq!(ask.names[0], *b"SD0001  KAS");
    let reads: usize = root.iter().map(|b| c.1.get(b).copied().unwrap_or(0)).sum();
    assert_eq!(reads, 201usize.div_ceil(16), "each root sector once");
}

/// **The descriptors, listed apart from every other text file.** A
/// descriptor's text, one with v1.0.7's comment line over it and `\r\n`
/// line ends, and one sealed under the descriptor's own purpose, two blocks
/// long: listed. A kpub's text, a note, an address sealed as text, a
/// descriptor of more keys than a unit holds, and one longer than the
/// buffer it is read into: not. The buffer is wiped after.
#[test]
fn the_descriptors_are_listed() {
    use kassigner_crypto::container::{seal, SealKdf};
    use kassigner_kaspa::kat::MULTISIG_45;
    use kassigner_protocol::container::Purpose;
    let keys = MULTISIG_45.kpubs;
    let three = format!("multi_hd45(2,{},{},{})", keys[0], keys[1], keys[2]);
    let five = format!(
        "# KasSigner multisig, 45' coordinated, 3-of-5\r\nmulti_hd45(3,{})\r\n",
        keys.join(",")
    );
    let sixth = keys[0].replace("kpub2J9", "kpub2J8");
    let six = format!("multi_hd45(2,{},{sixth})", keys.join(","));
    let long = format!("{three}{}", " ".repeat(1100));
    let mut sealed = [0u8; 1024];
    let n = seal(
        Purpose::Descriptor,
        five.as_bytes(),
        b"Correct-Horse-9",
        &[1; 16],
        &[2; 12],
        SealKdf::Pbkdf2Sha256,
        &mut sealed,
    )
    .unwrap();
    assert!(n > BLOCK_SIZE, "two blocks");
    let mut text = [0u8; 256];
    let address = b"kaspa:pqvgkyjeuxmd8k70egrrzpdz5rqj0acmr6y94mwsltxfp6nc50742295c3998";
    let t = seal(
        Purpose::Text,
        address,
        b"Correct-Horse-9",
        &[1; 16],
        &[2; 12],
        SealKdf::Pbkdf2Sha256,
        &mut text,
    )
    .unwrap();

    let mut c = formatted();
    for (name, bytes) in [
        (b"MD0001  TXT", three.as_bytes()),
        (b"MD0002  TXT", five.as_bytes()),
        (b"MD0003  TXT", &sealed[..n]),
        (b"KP0001  TXT", keys[0].as_bytes()),
        (b"NOTES   TXT", b"hello"),
        (b"MS0001  TXT", &text[..t]),
        (b"MD0004  TXT", six.as_bytes()),
        (b"MD0005  TXT", long.as_bytes()),
    ] {
        let info = mount_fat32(&mut c).unwrap();
        create_file(&mut c, &info, name, bytes).unwrap();
    }
    let mut scratch = [0u8; 1024];
    let mut names = [[0u8; 11]; 8];
    let mut ask = Request {
        name: card::name83(b"", b"TXT"),
        file: &mut scratch,
        len: 0,
        replace: false,
        names: &mut names,
        long: &mut [],
    };
    assert_eq!(
        card::run(Job::ListGroups, Kind::SdV2High, &mut c, &mut ask),
        Outcome::Listed { count: 3, extra: 0 }
    );
    assert_eq!(
        ask.names[..3],
        [*b"MD0001  TXT", *b"MD0002  TXT", *b"MD0003  TXT"]
    );
    assert!(scratch.iter().all(|&b| b == 0), "the buffer wiped");
}

/// **A group's addresses, listed apart from every other text file.**
/// `MSnnnn.TXT` holding a multisig address on Kaspa's main network, a line
/// end after it or not, one sealed as text, and a key's address, which a
/// group of one key has as rusty-kaspa's wallet makes it: listed. An ECDSA
/// key's address, one on another network, a note, and a multisig address
/// under another name: not.
#[test]
fn the_multisig_addresses_are_listed() {
    use kassigner_crypto::container::{seal, SealKdf};
    use kassigner_kaspa::address::{encode, Prefix, Version, MAX_ADDRESS_LEN};
    use kassigner_protocol::container::Purpose;
    let address = |prefix, version| {
        let mut out = [0u8; MAX_ADDRESS_LEN];
        let n = encode(prefix, version, &[7; 32], &mut out).unwrap();
        out[..n].to_vec()
    };
    let group = address(Prefix::Mainnet, Version::ScriptHash);
    let mut ended = group.clone();
    ended.extend_from_slice(b"\r\n");
    let mut sealed = [0u8; 256];
    let n = seal(
        Purpose::Text,
        &group,
        b"Correct-Horse-9",
        &[1; 16],
        &[2; 12],
        SealKdf::Pbkdf2Sha256,
        &mut sealed,
    )
    .unwrap();
    let single = address(Prefix::Mainnet, Version::PubKey);
    let testnet = address(Prefix::Testnet, Version::ScriptHash);
    let mut ecdsa = [0u8; MAX_ADDRESS_LEN];
    let e = encode(Prefix::Mainnet, Version::PubKeyEcdsa, &[7; 33], &mut ecdsa).unwrap();

    let mut c = formatted();
    for (name, bytes) in [
        (b"MS0001  TXT", &group[..]),
        (b"MS0002  TXT", &ended[..]),
        (b"MS0003  TXT", &sealed[..n]),
        (b"MS0004  TXT", &single[..]),
        (b"MS0005  TXT", &testnet[..]),
        (b"MS0006  TXT", b"hello"),
        (b"MS0007  TXT", &ecdsa[..e]),
        (b"AD0001  TXT", &group[..]),
    ] {
        let info = mount_fat32(&mut c).unwrap();
        create_file(&mut c, &info, name, bytes).unwrap();
    }
    let mut names = [[0u8; 11]; 8];
    let mut ask = Request {
        name: card::name83(b"MS", b"TXT"),
        file: Box::leak(Box::new([0u8; 0])),
        len: 0,
        replace: false,
        names: &mut names,
        long: &mut [],
    };
    assert_eq!(
        card::run(Job::ListAddresses, Kind::SdV2High, &mut c, &mut ask),
        Outcome::Listed { count: 4, extra: 0 }
    );
    assert_eq!(
        ask.names[..4],
        [
            *b"MS0001  TXT",
            *b"MS0002  TXT",
            *b"MS0003  TXT",
            *b"MS0004  TXT"
        ]
    );
}

/// **A card that fails while a name is looked up does not say the name is
/// free**: the save would then write over a file without asking. Reads fail
/// from each block the look-up takes, in turn.
#[test]
fn a_look_up_that_fails_is_not_a_free_name() {
    struct Fails<'a> {
        card: &'a mut Card,
        left: usize,
    }
    impl BlockDevice for Fails<'_> {
        fn blocks(&self) -> u32 {
            self.card.blocks()
        }
        fn read(&mut self, block: u32, buf: &mut [u8; BLOCK_SIZE]) -> Result<(), BlockError> {
            self.left = self.left.checked_sub(1).ok_or(BlockError::Io)?;
            self.card.read(block, buf)
        }
        fn write(&mut self, block: u32, data: &[u8; BLOCK_SIZE]) -> Result<(), BlockError> {
            self.card.write(block, data)
        }
    }
    let mut card = formatted();
    let name = card::name83(b"SD0001", &card::BACKUP_EXT);
    let info = mount_fat32(&mut card).unwrap();
    kassigner_fat32::fat32::create_file(&mut card, &info, &name, b"a backup").unwrap();
    let mut fails = Fails {
        card: &mut card,
        left: usize::MAX,
    };
    assert_eq!(card::exists(&mut fails, &name), Ok(true));
    let reads = usize::MAX - fails.left;
    for left in 0..reads {
        fails.left = left;
        assert_eq!(
            card::exists(&mut fails, &name),
            Err(Error::Device(BlockError::Io)),
            "{left} of {reads} blocks read"
        );
    }
}

/// **A delete says whether the file's bytes are gone from the card.** All of
/// them, as a rule; not those in a cluster that another entry names, as on a
/// damaged card. The file is off the card's list either way.
#[test]
fn a_delete_says_whether_the_bytes_are_gone() {
    for shared in [false, true] {
        let mut c = formatted();
        for name in [b"SD0001  KAS", b"SD0002  KAS"] {
            card::write(&mut c, name, &[0x5E; 300], false).expect("write");
        }
        if shared {
            // The second entry on the first one's cluster.
            let info = mount_fat32(&mut c).expect("mount");
            let (first, _, _) = find_file_in_root(&mut c, &info, b"SD0001  KAS").expect("first");
            let (_, sector, at) = find_file_in_root(&mut c, &info, b"SD0002  KAS").expect("second");
            let mut dir = [0u8; BLOCK_SIZE];
            c.read(sector, &mut dir).expect("dir");
            dir[at + 26..at + 28].copy_from_slice(&first.cluster_lo.to_le_bytes());
            c.write(sector, &dir).expect("dir");
        }
        let mut request = Request {
            name: *b"SD0001  KAS",
            ..none()
        };
        let outcome = card::run(Job::Delete, Kind::SdV2High, &mut c, &mut request);
        let expected = if shared {
            Outcome::NotErased
        } else {
            Outcome::Deleted
        };
        assert_eq!(outcome, expected);
        assert_eq!(files(&mut c), 1, "off the list");
    }
}

/// Write into the root, from its slot `at` on, an entry named `short` with
/// the long name `long` in front of it, as a computer writes one, on the
/// bytes of the file `of`. The slots it takes are written over.
fn put_long(c: &mut Card, at: usize, long: &str, short: &[u8; 11], of: &[u8; 11]) {
    let info = mount_fat32(c).expect("mount");
    let (_, sector, offset) = find_file_in_root(c, &info, of).expect("the file it shares");
    let mut dir = [0u8; BLOCK_SIZE];
    c.read(sector, &mut dir).expect("dir");
    let mut entry: [u8; 32] = dir[offset..offset + 32].try_into().unwrap();
    entry[..11].copy_from_slice(short);

    let mut units: Vec<u16> = long.encode_utf16().collect();
    let parts = units.len().div_ceil(13);
    units.push(0);
    units.resize(parts.max(units.len().div_ceil(13)) * 13, 0xFFFF);
    let mut set: Vec<[u8; 32]> = (1..=parts)
        .rev()
        .map(|seq| {
            let mut e = [0u8; 32];
            e[0] = seq as u8 | if seq == parts { 0x40 } else { 0 };
            e[11] = 0x0F;
            e[13] = lfn_checksum(short);
            let places = [1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30];
            for (k, place) in places.into_iter().enumerate() {
                let unit = units[(seq - 1) * 13 + k].to_le_bytes();
                e[place..place + 2].copy_from_slice(&unit);
            }
            e
        })
        .collect();
    set.push(entry);

    for (i, e) in set.iter().enumerate() {
        put_slot(c, at + i, e);
    }
}

/// Write the root's slot `at`.
fn put_slot(c: &mut Card, at: usize, entry: &[u8; 32]) {
    let info = mount_fat32(c).expect("mount");
    let per_cluster = usize::from(info.sectors_per_cluster) * 16;
    let mut cluster = info.root_cluster;
    for _ in 0..at / per_cluster {
        cluster = read_fat_entry(c, &info, cluster).expect("the root's chain");
    }
    let within = at % per_cluster;
    let sector = info.cluster_to_sector(cluster) + (within / 16) as u32;
    let mut dir = [0u8; BLOCK_SIZE];
    c.read(sector, &mut dir).expect("dir");
    dir[within % 16 * 32..][..32].copy_from_slice(entry);
    c.write(sector, &dir).expect("dir");
}

/// **What macOS leaves beside a file is on no list.** For each list: a file,
/// macOS's `._` one, a person's own whose name starts with a single `_`, and
/// another file, with room for the three that count. The `._` one holds what
/// the list looks for, so only its long name can tell. It is not listed, not
/// counted over, and pushes nothing off.
#[test]
fn what_macos_leaves_beside_a_file_is_on_no_list() {
    use kassigner_crypto::container::{seal, SealKdf};
    use kassigner_kaspa::kat::MULTISIG_45;
    use kassigner_protocol::container::Purpose;
    let mut sealed = [0u8; 256];
    let n = seal(
        Purpose::Text,
        b"sealed, so checked when opened",
        b"Correct-Horse-9",
        &[1; 16],
        &[2; 12],
        SealKdf::Pbkdf2Sha256,
        &mut sealed,
    )
    .unwrap();
    let keys = MULTISIG_45.kpubs;
    let group = format!("multi_hd45(2,{},{},{})", keys[0], keys[1], keys[2]);
    let backup = sealed_backup(b"Correct-Horse-9");
    for (job, letters, ext, bytes) in [
        (Job::ListPhotos, b"PH", b"JPG", &b"a photo"[..]),
        (Job::ListText, b"TX", b"TXT", b"hello"),
        (Job::ListText, b"TX", b"KSP", b"hello"),
        (Job::List, b"SD", b"KAS", &backup),
        (Job::List, b"KP", b"TXT", keys[0].as_bytes()),
        (Job::List, b"KM", b"K45", b"a cosigner's"),
        (Job::ListGroups, b"MD", b"TXT", group.as_bytes()),
        (Job::ListAddresses, b"MS", b"TXT", &sealed[..n]),
        (Job::ListCards, b"CV", b"TXT", &sealed[..n]),
    ] {
        let named = |i: u8| card::name83(&[letters[0], letters[1], b'0', b'0', b'0', i], ext);
        let mut c = formatted();
        let info = mount_fat32(&mut c).unwrap();
        create_file(&mut c, &info, &named(b'1'), bytes).unwrap();
        put_long(&mut c, 1, "._photo.jpg", &named(b'2'), &named(b'1'));
        put_long(&mut c, 3, "_photo.jpg", &named(b'3'), &named(b'1'));
        create_file(&mut c, &info, &named(b'4'), bytes).unwrap();

        let mut file = [0u8; 1024];
        let mut names = [[0u8; 11]; 3];
        let mut ask = Request {
            name: named(b'0'),
            file: &mut file,
            len: 0,
            replace: false,
            names: &mut names,
            long: &mut [],
        };
        assert_eq!(
            card::run(job, Kind::SdV2High, &mut c, &mut ask),
            Outcome::Listed { count: 3, extra: 0 },
            "{job:?} {ext:?}"
        );
        assert_eq!(names, [named(b'1'), named(b'3'), named(b'4')], "{job:?}");
    }
}

/// **Only a long name says which files are macOS's.** Photos as a Mac leaves
/// them: `._photo.jpg` and `_photo.jpg` have short names that differ in a
/// digit, and the first is left out. So is one whose long name is too long
/// to show, and one whose name lies across two of the root's sectors. Kept:
/// a file with no long name, whatever its short one starts with, and one
/// behind a `._` name that is not its own.
#[test]
fn the_long_name_tells_macos_files_from_a_persons() {
    let mut c = formatted();
    // Two sectors of root, and a photo in its last slots.
    for i in 0..20u8 {
        let info = mount_fat32(&mut c).unwrap();
        let name = card::name83(&[b'F', b'0' + i / 10, b'0' + i % 10], b"BIN");
        create_file(&mut c, &info, &name, b"filler").unwrap();
    }
    let info = mount_fat32(&mut c).unwrap();
    for name in [b"PHOTO   JPG", b"_OTHER  JPG", b"PLAIN   JPG"] {
        create_file(&mut c, &info, name, b"a photo").unwrap();
    }
    let of = b"PHOTO   JPG";
    put_long(&mut c, 0, "._photo.jpg", b"_PHOTO~1JPG", of);
    put_long(&mut c, 2, "_photo.jpg", b"_PHOTO~2JPG", of);
    let long = format!("._{}.jpg", "a long walk by the sea ".repeat(4));
    assert!(long.len() > 78, "longer than a list shows");
    put_long(&mut c, 4, &long, b"_ALONG~1JPG", of);
    // Its long name in slots 14 and 15, its entry in 16, the next sector's
    // first.
    put_long(&mut c, 14, "._across the two.jpg", b"_ACROS~1JPG", of);
    // A `._` name whose file is gone, then a file that is not its own.
    put_long(&mut c, 17, "._gone.jpg", b"_GONE~1 JPG", of);
    put_long(&mut c, 18, "", b"STAYS   JPG", of);

    let mut file = [0u8; 1024];
    let mut names = [[0u8; 11]; 8];
    let mut long = [0u8; 8 * card::LONG_SLOT];
    let mut ask = Request {
        name: *b"        JPG",
        file: &mut file,
        len: 0,
        replace: false,
        names: &mut names,
        long: &mut long,
    };
    assert_eq!(
        card::run(Job::ListPhotos, Kind::SdV2High, &mut c, &mut ask),
        Outcome::Listed { count: 5, extra: 0 }
    );
    let shown: Vec<_> = (0..5).map(|i| card::long_name(&long, i).unwrap()).collect();
    let kept = [
        "_photo.jpg",
        "STAYS.JPG",
        "PHOTO.JPG",
        "_OTHER.JPG",
        "PLAIN.JPG",
    ];
    assert_eq!(shown, kept);

    // The other walk of the root tells the same.
    let mut ask = Request {
        name: *b"        JPG",
        file: &mut file,
        len: 0,
        replace: false,
        names: &mut names,
        long: &mut [],
    };
    assert_eq!(
        card::run(Job::ListText, Kind::SdV2High, &mut c, &mut ask),
        Outcome::Listed { count: 5, extra: 0 }
    );
    assert_eq!(names[0], *b"_PHOTO~2JPG");
}

/// A card that answers the next transfers, reads and writes alike, with
/// `answers`, one each, and is sound after them. It notes where every
/// transfer began. A read that fails leaves other bytes in its buffer, as a
/// block that arrived wrong does.
struct Answers {
    card: Card,
    answers: std::collections::VecDeque<Result<(), BlockError>>,
    asked: Vec<u32>,
}

impl Answers {
    fn new(answers: &[Result<(), BlockError>]) -> Self {
        Self {
            card: formatted(),
            answers: answers.iter().copied().collect(),
            asked: Vec::new(),
        }
    }
    fn answer(&mut self, at: u32) -> Result<(), BlockError> {
        self.asked.push(at);
        self.answers.pop_front().unwrap_or(Ok(()))
    }
}

impl BlockDevice for Answers {
    fn blocks(&self) -> u32 {
        self.card.blocks()
    }
    fn read(&mut self, block: u32, buf: &mut [u8; BLOCK_SIZE]) -> Result<(), BlockError> {
        self.read_many(block, buf)
    }
    fn write(&mut self, block: u32, data: &[u8; BLOCK_SIZE]) -> Result<(), BlockError> {
        self.write_many(block, data)
    }
    fn read_many(&mut self, block: u32, out: &mut [u8]) -> Result<(), BlockError> {
        if let Err(e) = self.answer(block) {
            out.fill(0xEE);
            return Err(e);
        }
        self.card.read_many(block, out)
    }
    fn write_many(&mut self, block: u32, data: &[u8]) -> Result<(), BlockError> {
        self.answer(block)?;
        self.card.write_many(block, data)
    }
}

const IO: Result<(), BlockError> = Err(BlockError::Io);

/// **A read that fails once is made again and gives the card's bytes**, one
/// block or many. Of a long read only the part that failed is made again,
/// and the watchdog is fed before every try.
#[test]
fn a_read_that_fails_once_is_made_again() {
    let data: Vec<u8> = (0..80 * BLOCK_SIZE).map(|i| (i % 251) as u8).collect();
    for (answers, asked) in [
        (&[IO][..], &[1000, 1000, 1032, 1064][..]),
        (&[Ok(()), IO], &[1000, 1032, 1032, 1064]),
        (&[Ok(()), IO, IO], &[1000, 1032, 1032, 1032, 1064]),
        // Every part has its own tries.
        (&[IO, IO, Ok(()), IO], &[1000, 1000, 1000, 1032, 1032, 1064]),
    ] {
        let mut card = Answers::new(answers);
        card.card.write_many(1000, &data).unwrap();
        let calls = std::cell::Cell::new(0);
        let mut alive = || calls.set(calls.get() + 1);
        let mut fed = card::Alive::new(&mut card, &mut alive).reading_again();
        let mut back = vec![0u8; data.len()];
        assert_eq!(fed.read_many(1000, &mut back), Ok(()));
        assert!(back == data);
        assert_eq!(card.asked, asked);
        assert_eq!(calls.get(), asked.len(), "fed before every try");
    }

    let mut card = Answers::new(&[IO, IO]);
    card.card.write_many(1000, &data).unwrap();
    let calls = std::cell::Cell::new(0);
    let mut alive = || calls.set(calls.get() + 1);
    let mut fed = card::Alive::new(&mut card, &mut alive).reading_again();
    let mut back = [0u8; BLOCK_SIZE];
    assert_eq!(fed.read(1001, &mut back), Ok(()));
    assert_eq!(back[..], data[BLOCK_SIZE..2 * BLOCK_SIZE]);
    assert_eq!((card.asked, calls.get()), (vec![1001; 3], 3));
}

/// **A photo whose read fails once is read**, as the unit reads it.
#[test]
fn a_photo_whose_read_fails_once_is_read() {
    let photo: Vec<u8> = (0..100_000).map(|i| (i % 253) as u8).collect();
    let mut card = Answers::new(&[]);
    card::write(&mut card.card, b"PHOTO   JPG", &photo, false).unwrap();
    let mut whole = vec![0u8; photo.len()];
    card::read(&mut card, b"PHOTO   JPG", &mut whole).unwrap();
    // Every transfer it takes fails once, in turn.
    for bad in 0..card.asked.len() {
        card.asked.clear();
        card.answers = vec![Ok(()); bad].into();
        card.answers.push_back(IO);
        let mut alive = || ();
        let mut fed = card::Alive::new(&mut card, &mut alive).reading_again();
        let mut file = vec![0u8; photo.len()];
        let mut read = Request {
            name: *b"PHOTO   JPG",
            file: &mut file,
            ..none()
        };
        let outcome = card::run(Job::Read, Kind::SdV2High, &mut fed, &mut read);
        assert_eq!(outcome, Outcome::Read(photo.len()), "{bad}");
        assert!(file == photo, "{bad}");
    }
}

/// **A read that goes on failing stops after three tries**, with the card's
/// own error, and nothing after it is asked for.
#[test]
fn a_read_that_always_fails_stops_after_three_tries() {
    let mut buf = vec![0u8; 80 * BLOCK_SIZE];
    let mut alive = || ();
    let mut card = Answers::new(&[IO; 9]);
    let mut fed = card::Alive::new(&mut card, &mut alive).reading_again();
    assert_eq!(fed.read_many(1000, &mut buf), IO);
    assert_eq!(card.asked, [1000; 3]);

    let mut card = Answers::new(&[IO; 9]);
    let mut fed = card::Alive::new(&mut card, &mut alive).reading_again();
    assert_eq!(fed.read(7, &mut [0; BLOCK_SIZE]), IO);
    assert_eq!(card.asked, [7; 3]);
}

/// **A card that is gone, or a request that is wrong, is not tried again**,
/// nor is a card that goes between two tries.
#[test]
fn a_card_gone_or_a_wrong_request_is_not_tried_again() {
    let gone = Err(BlockError::NotPresent);
    let past = Err(BlockError::OutOfRange {
        block: 7,
        blocks: 0,
    });
    let mut alive = || ();
    for (answers, end, tries) in [
        (&[gone][..], gone, 1),
        (&[past], past, 1),
        (&[IO, gone], gone, 2),
    ] {
        let mut card = Answers::new(answers);
        let mut fed = card::Alive::new(&mut card, &mut alive).reading_again();
        assert_eq!(fed.read(7, &mut [0; BLOCK_SIZE]), end);
        assert_eq!(card.asked, vec![7; tries]);

        let mut card = Answers::new(answers);
        let mut fed = card::Alive::new(&mut card, &mut alive).reading_again();
        assert_eq!(fed.read_many(7, &mut [0; 2 * BLOCK_SIZE]), end);
        assert_eq!(card.asked, vec![7; tries]);
    }
}

/// **A write that fails is never repeated**, and a board that did not ask
/// for it has no read repeated either.
#[test]
fn a_failed_write_is_not_repeated() {
    let mut alive = || ();
    let mut card = Answers::new(&[IO]);
    let mut fed = card::Alive::new(&mut card, &mut alive).reading_again();
    assert_eq!(fed.write(7, &[0; BLOCK_SIZE]), IO);
    assert_eq!(card.asked, [7]);

    let mut card = Answers::new(&[IO]);
    let mut fed = card::Alive::new(&mut card, &mut alive).reading_again();
    assert_eq!(fed.write_many(1000, &[0; 80 * BLOCK_SIZE]), IO);
    assert_eq!(card.asked, [1000]);

    let mut card = Answers::new(&[IO]);
    let mut fed = card::Alive::new(&mut card, &mut alive);
    assert_eq!(fed.read(7, &mut [0; BLOCK_SIZE]), IO);
    assert_eq!(card.asked, [7]);
}

/// **No job reads from or writes to an old volume under ExFAT or NTFS.** The
/// card is all the other file system's, from sector 0, and the old FAT32
/// volume, with a backup in it, is still at sector 8192. Every job but the
/// probe and the format fails as on a card with no FAT32, and every block of
/// the card is as it was. With sector 0 empty, the same volume reads and
/// saves.
#[test]
fn no_job_uses_a_volume_under_another_file_system() {
    const AT: u32 = 8192;
    const NAME: &[u8; 11] = b"SD0001  KAS";
    let mut volume = formatted();
    card::write(&mut volume, NAME, &[0x5E; 300], false).expect("old backup");
    let blocks = |c: &mut Card| -> Vec<[u8; BLOCK_SIZE]> {
        let mut block = [0u8; BLOCK_SIZE];
        let mut all = Vec::new();
        for at in 0..c.blocks() {
            c.read(at, &mut block).expect("read");
            all.push(block);
        }
        all
    };
    let old = [vec![[0u8; BLOCK_SIZE]; AT as usize], blocks(&mut volume)].concat();
    let jobs = [
        Job::NextName,
        Job::Exists,
        Job::Write,
        Job::ListText,
        Job::ListPhotos,
        Job::List,
        Job::ListGroups,
        Job::ListAddresses,
        Job::ListCards,
        Job::Read,
        Job::Delete,
        Job::Test,
    ];
    let done = |c: &mut Card, job, replace| {
        let mut request = Request {
            name: *NAME,
            file: &mut [0x11; 600],
            len: 200,
            replace,
            names: &mut [[0; 11]; 4],
            long: &mut [],
        };
        card::run(job, Kind::SdV2High, c, &mut request)
    };

    let mut empty = Memory::new(old.clone());
    assert_eq!(done(&mut empty, Job::Read, false), Outcome::Read(300));
    assert_eq!(done(&mut empty, Job::Write, true), Outcome::Written);

    for name in [b"\xEB\x76\x90EXFAT   ", b"\xEB\x52\x90NTFS    "] {
        let mut card = Memory::new(old.clone());
        let mut boot = [0u8; BLOCK_SIZE];
        boot[..11].copy_from_slice(name);
        boot[510..].copy_from_slice(&[0x55, 0xAA]);
        card.write(0, &boot).expect("boot sector");
        let before = blocks(&mut card);
        let refused = Outcome::Failed(Error::Filesystem("No FAT32 filesystem found"));
        for job in jobs {
            for replace in [false, true] {
                assert_eq!(done(&mut card, job, replace), refused, "{job:?}");
            }
        }
        assert!(blocks(&mut card) == before, "written to");
    }
}
