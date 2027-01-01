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

//! What is looked at twice, or once more, before and after a write. The jobs
//! of the unit against a card that lies once are in `kassigner-fw`'s
//! `tests/lying_card.rs`; here is what they do not reach.

use kassigner_fat32::block::{BlockDevice, Error, Memory, BLOCK_SIZE};
use kassigner_fat32::fat32::{
    create_file, delete_file, do_format_fat32, file_holds, find_file_in_root, list_root_dir_lfn,
    mount_fat32, overwrite_file, read_fat_entry, read_file, write_dir_entry_with_long_name,
    write_fat_entry, DirEntry, Erased, Fat32Error, Fat32Info,
};

type Card = Memory<Vec<[u8; BLOCK_SIZE]>>;

fn formatted() -> (Card, Fat32Info) {
    let mut card = Memory::new(vec![[0u8; BLOCK_SIZE]; 128 * 1024]);
    do_format_fat32(&mut card).expect("format");
    let info = mount_fat32(&mut card).expect("mount");
    (card, info)
}

/// **A file whose last cluster the table calls free is not a save, and still
/// reads.** Free, reserved and bad words, on a chain of one and of three.
#[test]
fn a_chain_with_no_end_mark_is_no_save_and_still_reads() {
    for len in [100, 1300] {
        let (mut card, info) = formatted();
        let data: Vec<u8> = (0..len).map(|i| i as u8).collect();
        let entry = create_file(&mut card, &info, b"BACKUP  KAS", &data).expect("create");
        assert_eq!(file_holds(&mut card, &info, &entry, &data), Ok(true));
        let last = entry.first_cluster() + (len as u32).div_ceil(info.cluster_bytes()) - 1;
        for (word, end) in [
            (0, false),
            (1, false),
            (0x0FFF_FFF8, true),
            (0x0FFF_FFFF, true),
        ] {
            write_fat_entry(&mut card, &info, last, word).expect("word");
            let holds = file_holds(&mut card, &info, &entry, &data);
            assert_eq!(holds, Ok(end), "{len} bytes, {word:#x}");
            let mut out = vec![0u8; len];
            assert_eq!(read_file(&mut card, &info, &entry, &mut out), Ok(len));
            assert_eq!(out, data, "still read, to be rescued");
        }
    }
    // An empty file has no chain to end.
    let (mut card, info) = formatted();
    let entry = create_file(&mut card, &info, b"EMPTY   TXT", b"").expect("create");
    assert_eq!(file_holds(&mut card, &info, &entry, b""), Ok(true));
}

/// One read of a card gives zeros.
struct Zeros<'a> {
    card: &'a mut Card,
    left: usize,
}

impl BlockDevice for Zeros<'_> {
    fn blocks(&self) -> u32 {
        self.card.blocks()
    }
    fn read(&mut self, block: u32, buf: &mut [u8; BLOCK_SIZE]) -> Result<(), Error> {
        self.card.read(block, buf)?;
        if self.left == 0 {
            buf.fill(0);
        }
        self.left = self.left.wrapping_sub(1);
        Ok(())
    }
    fn write(&mut self, block: u32, data: &[u8; BLOCK_SIZE]) -> Result<(), Error> {
        self.card.write(block, data)
    }
}

/// **A long name written while the card gives zeros once hides no other
/// file.** The unit writes none; a caller that does has the same care.
#[test]
fn a_long_name_on_a_misread_sector_hides_no_other() {
    let long: Vec<u16> = "a-name-of-two-entries".encode_utf16().collect();
    let entry = DirEntry {
        name: *b"LONG    TXT",
        attr: 0x20,
        cluster_hi: 0,
        cluster_lo: 0,
        file_size: 0,
    };
    let names = |card: &mut Card, info: &Fat32Info| {
        let mut names = Vec::new();
        list_root_dir_lfn(card, info, |e, _, _| {
            names.push(e.name);
            true
        })
        .expect("list");
        names
    };
    // The set in the marker's sector, in a hole, and past the marker.
    for (files, holes) in [(5, 0), (12, 4), (14, 0)] {
        let mut refused = 0;
        for left in 0..40 {
            let (mut card, info) = formatted();
            // Room for the set past the first sector of the root.
            write_fat_entry(&mut card, &info, info.root_cluster, 5_000).expect("grow");
            write_fat_entry(&mut card, &info, 5_000, 0x0FFF_FFFF).expect("end");
            let mut kept = Vec::new();
            for n in 0..files {
                let mut name = *b"FILE00  KAS";
                name[4..6].copy_from_slice(format!("{n:02}").as_bytes());
                create_file(&mut card, &info, &name, b"x").expect("file");
                if (3..3 + holes).contains(&n) {
                    let _ = delete_file(&mut card, &info, &name).expect("hole");
                } else {
                    kept.push(name);
                }
            }
            let mut lying = Zeros {
                card: &mut card,
                left,
            };
            let done = write_dir_entry_with_long_name(&mut lying, &info, &entry, &long);
            let now = names(&mut card, &info);
            assert!(
                kept.iter().all(|name| now.contains(name)),
                "{files} files, read {left}: {done:?}, {now:?}"
            );
            match done {
                Ok(()) => assert!(now.contains(&entry.name), "read {left}"),
                Err(_) => refused += 1,
            }
        }
        assert!(refused > 0, "{files} files: the zeros were met");
    }
}

/// An entry that is not the one the walk found is not marked deleted, and a
/// name taken since the walk is not written over: the answer is that the card
/// was misread.
#[test]
fn a_second_look_that_differs_says_so() {
    let (mut card, info) = formatted();
    for name in [b"FIRST   KAS", b"SECOND  KAS"] {
        create_file(&mut card, &info, name, b"bytes").expect("file");
    }
    let misread = Fat32Error::Format("Card misread, try again");
    let mut met = 0;
    for left in 0..30 {
        let mut again = Memory::new(
            (0..card.blocks())
                .map(|b| {
                    let mut block = [0u8; BLOCK_SIZE];
                    card.read(b, &mut block).unwrap();
                    block
                })
                .collect::<Vec<_>>(),
        );
        let done = delete_file(
            &mut Zeros {
                card: &mut again,
                left,
            },
            &info,
            b"FIRST   KAS",
        );
        met += usize::from(done == Err(misread));
        assert!(find_file_in_root(&mut again, &info, b"SECOND  KAS").is_ok());
    }
    assert!(met > 2, "{met}");
}

/// What a card shows for one block instead of what it holds, and when.
struct Shows<'a> {
    card: &'a mut Card,
    block: u32,
    instead: [u8; BLOCK_SIZE],
    when: When,
    reads: usize,
}

enum When {
    /// For the read of the block of this number, from 0.
    Once(usize),
    /// From the first write to this block on.
    After(u32, bool),
}

impl BlockDevice for Shows<'_> {
    fn blocks(&self) -> u32 {
        self.card.blocks()
    }
    fn read(&mut self, block: u32, buf: &mut [u8; BLOCK_SIZE]) -> Result<(), Error> {
        self.card.read(block, buf)?;
        if block == self.block {
            let now = match self.when {
                When::Once(n) => n == self.reads,
                When::After(_, begun) => begun,
            };
            if now {
                *buf = self.instead;
            }
            self.reads += 1;
        }
        Ok(())
    }
    fn write(&mut self, block: u32, data: &[u8; BLOCK_SIZE]) -> Result<(), Error> {
        if let When::After(at, begun) = &mut self.when {
            *begun |= *at == block;
        }
        self.card.write(block, data)
    }
}

/// **A delete that is shown a wrong table zeroes and frees nothing of another
/// file.** A file inside a folder is not on the root's list, so nothing but
/// the table says that its cluster is taken. The table is shown once with the
/// deleted file's chain running into it; and, from the moment the zeros are
/// written, as if the other file had no space.
#[test]
fn a_wrong_table_does_not_lead_a_delete_into_another_file() {
    const OTHER: u32 = 100;
    let ours = [0xAB; BLOCK_SIZE];
    let set = |table: &mut [u8; BLOCK_SIZE], cluster: u32, word: u32| {
        let at = cluster as usize * 4;
        table[at..at + 4].copy_from_slice(&word.to_le_bytes());
    };
    let mut met = 0;
    for case in 0..14 {
        let (mut card, info) = formatted();
        let entry = create_file(&mut card, &info, b"BACKUP  KAS", &[0x5E; 1300]).expect("file");
        let first = entry.first_cluster();
        let there = info.cluster_to_sector(OTHER);
        card.write(there, &ours).expect("the other file");
        write_fat_entry(&mut card, &info, OTHER, 0x0FFF_FFFF).expect("its space");
        let mut instead = [0u8; BLOCK_SIZE];
        card.read(info.fat_start_sector, &mut instead)
            .expect("table");
        let when = match case {
            13 => {
                set(&mut instead, OTHER, 0);
                set(&mut instead, first, 0x0FFF_FFFF);
                When::After(info.cluster_to_sector(first), false)
            }
            n => {
                set(&mut instead, first, OTHER);
                When::Once(n)
            }
        };
        let mut card_now = Shows {
            card: &mut card,
            block: info.fat_start_sector,
            instead,
            when,
            reads: 0,
        };
        let done = delete_file(&mut card_now, &info, b"BACKUP  KAS");
        met += usize::from(done == Err(Fat32Error::Format("Card misread, try again")));
        let mut now = [0u8; BLOCK_SIZE];
        card.read(there, &mut now).expect("read");
        assert_eq!(now, ours, "case {case}: {done:?}: its bytes");
        assert_eq!(
            read_fat_entry(&mut card, &info, OTHER),
            Ok(0x0FFF_FFFF),
            "case {case}: {done:?}: its space"
        );
    }
    assert!(met > 2, "{met}");
}

/// **A save that is shown a wrong table writes over nothing of another
/// file.** The new file's data goes where its chain says, and the chain is
/// read from the card: shown once, at each read in turn, with a link into the
/// other file.
#[test]
fn a_wrong_table_does_not_lead_a_save_into_another_file() {
    const OTHER: u32 = 100;
    let ours = [0xAB; BLOCK_SIZE];
    let card_with_other = || {
        let (mut card, info) = formatted();
        let there = info.cluster_to_sector(OTHER);
        card.write(there, &ours).expect("the other file");
        write_fat_entry(&mut card, &info, OTHER, 0x0FFF_FFFF).expect("its space");
        (card, info, there)
    };
    let data = [0x5E; 1300];
    // Where the file goes, and the table once it is there.
    let (mut card, info, _) = card_with_other();
    let first = create_file(&mut card, &info, b"BACKUP  KAS", &data)
        .expect("file")
        .first_cluster();
    let mut instead = [0u8; BLOCK_SIZE];
    card.read(info.fat_start_sector, &mut instead)
        .expect("table");
    let at = first as usize * 4;
    instead[at..at + 4].copy_from_slice(&OTHER.to_le_bytes());

    let mut met = 0;
    for n in 0..16 {
        let (mut card, info, there) = card_with_other();
        let mut shown = Shows {
            card: &mut card,
            block: info.fat_start_sector,
            instead,
            when: When::Once(n),
            reads: 0,
        };
        let done = create_file(&mut shown, &info, b"BACKUP  KAS", &data);
        met += usize::from(done.is_err());
        let mut now = [0u8; BLOCK_SIZE];
        card.read(there, &mut now).expect("read");
        assert_eq!(now, ours, "read {n}");
        let found = find_file_in_root(&mut card, &info, b"BACKUP  KAS");
        // Shown wrong after the file was on the list, it is said to have
        // failed and is there; never the other way.
        assert!(found.is_ok() || done.is_err(), "read {n}");
        if let Ok((entry, _, _)) = found {
            assert_eq!(file_holds(&mut card, &info, &entry, &data), Ok(true));
        }
    }
    assert!(met > 2, "{met}");
}

/// **An entry shown wrong leads a delete or an overwrite into no other
/// file.** The root is shown once, at each read in turn, with the file's
/// entry naming the first cluster of a file inside a folder.
#[test]
fn a_wrong_entry_leads_into_no_other_file() {
    const OTHER: u32 = 100;
    let ours = [0xAB; BLOCK_SIZE];
    for overwrite in [false, true] {
        let mut met = 0;
        for n in 0..10 {
            let (mut card, info) = formatted();
            create_file(&mut card, &info, b"BACKUP  KAS", &[0x5E; 200]).expect("file");
            let there = info.cluster_to_sector(OTHER);
            card.write(there, &ours).expect("the other file");
            write_fat_entry(&mut card, &info, OTHER, 0x0FFF_FFFF).expect("its space");
            let root = info.cluster_to_sector(info.root_cluster);
            let mut instead = [0u8; BLOCK_SIZE];
            card.read(root, &mut instead).expect("root");
            instead[26..28].copy_from_slice(&(OTHER as u16).to_le_bytes());
            let mut shown = Shows {
                card: &mut card,
                block: root,
                instead,
                when: When::Once(n),
                reads: 0,
            };
            let done = if overwrite {
                overwrite_file(&mut shown, &info, b"BACKUP  KAS", &[0x77; 200])
            } else {
                delete_file(&mut shown, &info, b"BACKUP  KAS").map(|_| ())
            };
            met += usize::from(done == Err(Fat32Error::Format("Card misread, try again")));
            let mut now = [0u8; BLOCK_SIZE];
            card.read(there, &mut now).expect("read");
            assert_eq!(now, ours, "read {n}: {done:?}: its bytes");
            assert_eq!(
                read_fat_entry(&mut card, &info, OTHER),
                Ok(0x0FFF_FFFF),
                "read {n}: {done:?}: its space"
            );
        }
        assert!(met > 1, "{met}");
    }
}

/// **What lies past the end of the list stays hidden when the sector after it
/// is shown as zeros once.** The new entry takes the last place of a sector,
/// so the end goes to the next one, where an old entry is: taken for zeros,
/// no end would be written, and the old entry would come back as a file.
#[test]
fn an_end_shown_where_there_is_none_brings_back_no_old_entry() {
    let mut refused = 0;
    for n in 0..8 {
        let (mut card, info) = formatted();
        write_fat_entry(&mut card, &info, info.root_cluster, 5_000).expect("grow");
        write_fat_entry(&mut card, &info, 5_000, 0x0FFF_FFFF).expect("end");
        let next = info.cluster_to_sector(5_000);
        let mut old = [0u8; BLOCK_SIZE];
        old[..11].copy_from_slice(b"GHOST   TXT");
        old[11] = 0x20;
        for i in 0..15 {
            let mut name = *b"FILE00  KAS";
            name[4..6].copy_from_slice(format!("{i:02}").as_bytes());
            create_file(&mut card, &info, &name, b"x").expect("file");
        }
        card.write(next, &old).expect("an old entry past the end");
        let mut shown = Shows {
            card: &mut card,
            block: next,
            instead: [0; BLOCK_SIZE],
            when: When::Once(n),
            reads: 0,
        };
        let done = create_file(&mut shown, &info, b"NEW     KAS", b"x").err();
        refused += usize::from(done.is_some());
        assert!(
            find_file_in_root(&mut card, &info, b"GHOST   TXT").is_err(),
            "read {n}: {done:?}"
        );
    }
    assert!(refused > 0, "the zeros were met");
}

/// **A delete or an overwrite finds the file on the list, not one of the same
/// name in a folder.** The list is two clusters long and the file is in the
/// second; the link to it is shown once as leading into the folder, where a
/// copy of the same name is.
#[test]
fn a_wrong_link_of_the_list_leads_into_no_folder() {
    const FOLDER: u32 = 100;
    const COPY: u32 = 101;
    let ours = [0xAB; BLOCK_SIZE];
    for overwrite in [false, true] {
        let mut met = 0;
        for n in 0..12 {
            let (mut card, info) = formatted();
            for i in 0..16 {
                let mut name = *b"FILE00  KAS";
                name[4..6].copy_from_slice(format!("{i:02}").as_bytes());
                create_file(&mut card, &info, &name, b"x").expect("file");
            }
            create_file(&mut card, &info, b"BACKUP  KAS", b"on the list").expect("file");
            let mut held = [0u8; BLOCK_SIZE];
            held[..11].copy_from_slice(b"BACKUP  KAS");
            held[11] = 0x20;
            held[26..28].copy_from_slice(&(COPY as u16).to_le_bytes());
            held[28..32].copy_from_slice(&512u32.to_le_bytes());
            card.write(info.cluster_to_sector(FOLDER), &held).unwrap();
            card.write(info.cluster_to_sector(COPY), &ours).unwrap();
            for cluster in [FOLDER, COPY] {
                write_fat_entry(&mut card, &info, cluster, 0x0FFF_FFFF).unwrap();
            }
            let mut instead = [0u8; BLOCK_SIZE];
            card.read(info.fat_start_sector, &mut instead).unwrap();
            let at = info.root_cluster as usize * 4;
            instead[at..at + 4].copy_from_slice(&FOLDER.to_le_bytes());
            let mut shown = Shows {
                card: &mut card,
                block: info.fat_start_sector,
                instead,
                when: When::Once(n),
                reads: 0,
            };
            let done = if overwrite {
                overwrite_file(&mut shown, &info, b"BACKUP  KAS", &[0x77; 200])
            } else {
                delete_file(&mut shown, &info, b"BACKUP  KAS").map(|_| ())
            };
            met += usize::from(done.is_err());
            for (cluster, want) in [(FOLDER, held), (COPY, ours)] {
                let mut now = [0u8; BLOCK_SIZE];
                card.read(info.cluster_to_sector(cluster), &mut now)
                    .unwrap();
                assert!(now == want, "read {n}: {done:?}: cluster {cluster}");
                let word = read_fat_entry(&mut card, &info, cluster);
                assert_eq!(word, Ok(0x0FFF_FFFF), "read {n}: {done:?}: {cluster}");
            }
        }
        assert!(met > 0);
    }
}

/// **A long name goes on the list, not into another file** that a wrong link
/// of the list leads to: one that begins with zeros looks like free places.
#[test]
fn a_wrong_link_leads_a_long_name_into_no_other_file() {
    const OTHER: u32 = 100;
    let mut ours = [0u8; BLOCK_SIZE];
    ours[BLOCK_SIZE - 1] = 0xAB;
    let entry = DirEntry {
        name: *b"LONG    TXT",
        attr: 0x20,
        cluster_hi: 0,
        cluster_lo: 0,
        file_size: 0,
    };
    let long: Vec<u16> = "a-long-name".encode_utf16().collect();
    let mut met = 0;
    for n in 0..8 {
        let (mut card, info) = formatted();
        for i in 0..17 {
            let mut name = *b"FILE00  KAS";
            name[4..6].copy_from_slice(format!("{i:02}").as_bytes());
            create_file(&mut card, &info, &name, b"x").expect("file");
        }
        let there = info.cluster_to_sector(OTHER);
        card.write(there, &ours).unwrap();
        write_fat_entry(&mut card, &info, OTHER, 0x0FFF_FFFF).unwrap();
        let mut instead = [0u8; BLOCK_SIZE];
        card.read(info.fat_start_sector, &mut instead).unwrap();
        let at = info.root_cluster as usize * 4;
        instead[at..at + 4].copy_from_slice(&OTHER.to_le_bytes());
        let mut shown = Shows {
            card: &mut card,
            block: info.fat_start_sector,
            instead,
            when: When::Once(n),
            reads: 0,
        };
        let done = write_dir_entry_with_long_name(&mut shown, &info, &entry, &long);
        met += usize::from(done.is_err());
        let mut now = [0u8; BLOCK_SIZE];
        card.read(there, &mut now).unwrap();
        assert!(now == ours, "read {n}: {done:?}");
    }
    assert!(met > 0);
}

/// A card that fails the reads of some sectors, from the first write on: each
/// so many times, then as it should.
struct Unread<'a> {
    card: &'a mut Card,
    /// The sector, and how many of its reads are still to fail.
    fails: Vec<(u32, usize)>,
    /// A sector whose writes are taken and not kept.
    forgets: Option<u32>,
    /// The sector at whose first read back the card dies: no read works from
    /// it on, or, if true, from the one after it.
    dies_at: Option<(u32, bool)>,
    dead: bool,
    wrote: bool,
    failed: usize,
    writes: Vec<(u32, [u8; BLOCK_SIZE])>,
}

impl<'a> Unread<'a> {
    fn new(card: &'a mut Card, fails: Vec<(u32, usize)>) -> Self {
        Self {
            card,
            fails,
            forgets: None,
            dies_at: None,
            dead: false,
            wrote: false,
            failed: 0,
            writes: Vec::new(),
        }
    }
}

impl BlockDevice for Unread<'_> {
    fn blocks(&self) -> u32 {
        self.card.blocks()
    }
    fn read(&mut self, block: u32, buf: &mut [u8; BLOCK_SIZE]) -> Result<(), Error> {
        let fails = self.fails.iter_mut().find(|f| f.0 == block && f.1 > 0);
        if let Some(left) = fails.filter(|_| self.wrote) {
            left.1 -= 1;
            self.failed += 1;
            return Err(Error::Io);
        }
        let last = self.dies_at.is_some_and(|(at, after)| at == block && after);
        if self.dead || self.dies_at == Some((block, false)) {
            self.dead = true;
            return Err(Error::Io);
        }
        self.dead = last;
        self.card.read(block, buf)
    }
    fn write(&mut self, block: u32, data: &[u8; BLOCK_SIZE]) -> Result<(), Error> {
        self.wrote = true;
        self.writes.push((block, *data));
        if self.forgets == Some(block) {
            return Ok(());
        }
        self.card.write(block, data)
    }
}

/// The name of the file the tests below delete, or write over.
const GONE: &[u8; 11] = b"GONE    KAS";

/// A card with a file of five one-sector clusters, and those sectors.
fn five_sectors() -> (Card, Fat32Info, Vec<u32>) {
    let (mut card, info) = formatted();
    let entry = create_file(&mut card, &info, GONE, &[0x5A; 5 * BLOCK_SIZE]).expect("create");
    let first = info.cluster_to_sector(entry.first_cluster());
    (card, info, (first..first + 5).collect())
}

/// Whether each sector's cluster is free, and whether it holds only zeros.
fn free_and_zero(card: &mut Card, info: &Fat32Info, sectors: &[u32]) -> Vec<(bool, bool)> {
    let look = |&s: &u32| {
        let cluster = 2 + s - info.data_start_sector;
        let free = read_fat_entry(card, info, cluster) == Ok(0);
        let mut buf = [0xFF; BLOCK_SIZE];
        card.read(s, &mut buf).expect("read");
        (free, buf == [0; BLOCK_SIZE])
    };
    sectors.iter().map(look).collect()
}

/// **A deleted file's sector that cannot be read back is not called erased**,
/// and one that can be the second time is. Its cluster and those after it are
/// kept used, and none of those is read back, for the time a failing card
/// takes over each; every one is still written over.
#[test]
fn a_delete_reads_its_zeros_back_and_a_failed_read_again() {
    for (which, fails, erased) in [(0, 1, true), (4, 1, true), (0, 2, false), (2, 2, false)] {
        let (mut card, info, sectors) = five_sectors();
        let mut bad = Unread::new(&mut card, vec![(sectors[which], fails)]);
        let out = delete_file(&mut bad, &info, GONE);
        assert_eq!(bad.failed, fails, "sector {which}");
        let expected = if erased { Erased::All } else { Erased::NotAll };
        assert_eq!(out, Ok(expected), "sector {which}, {fails} failed");
        assert!(find_file_in_root(&mut card, &info, GONE).is_err(), "gone");
        let is: Vec<_> = (0..5).map(|i| (erased || i < which, true)).collect();
        assert_eq!(free_and_zero(&mut card, &info, &sectors), is);
    }
    // Two that cannot be read: only the first is asked for, twice.
    let (mut card, info, sectors) = five_sectors();
    let bad = [1, 3].map(|i| (sectors[i], usize::MAX)).to_vec();
    let mut bad = Unread::new(&mut card, bad);
    assert_eq!(delete_file(&mut bad, &info, GONE), Ok(Erased::NotAll));
    assert_eq!(bad.failed, 2);
}

/// **A delete that finds old bytes says so and keeps them out of free space**:
/// their cluster and those after it stay used, and the others are still
/// written over.
#[test]
fn a_delete_that_finds_old_bytes_does_not_free_them() {
    for which in 0..5 {
        let (mut card, info, sectors) = five_sectors();
        let mut bad = Unread::new(&mut card, Vec::new());
        bad.forgets = Some(sectors[which]);
        assert_eq!(delete_file(&mut bad, &info, GONE), Ok(Erased::NotAll));
        let is: Vec<_> = (0..5).map(|i| (i < which, i != which)).collect();
        assert_eq!(free_and_zero(&mut card, &info, &sectors), is, "{which}");
    }
}

/// **A card that fails for good while the zeros are read back still gets
/// "not erased"**, not a delete that failed: the file is off the list. From
/// each of the file's sectors on no read works, the table's included; or a
/// sector keeps old bytes, and the table cannot be read after.
#[test]
fn a_card_that_dies_after_the_zeros_is_not_a_failed_delete() {
    for which in 0..5 {
        for forgets in [false, true] {
            let (mut card, info, sectors) = five_sectors();
            let mut bad = Unread::new(&mut card, Vec::new());
            if forgets {
                bad.forgets = Some(sectors[which]);
            }
            bad.dies_at = Some((sectors[which], forgets));
            assert_eq!(
                delete_file(&mut bad, &info, GONE),
                Ok(Erased::NotAll),
                "sector {which}, old bytes {forgets}"
            );
            assert!(bad.dead, "it did die");
            assert!(find_file_in_root(&mut card, &info, GONE).is_err(), "gone");
        }
    }
}

/// **A save over a file is saved whatever its old bytes do**: old bytes that
/// stay, or that cannot be read back, leave their cluster used and the save
/// as good as it was.
#[test]
fn an_overwrite_is_saved_when_the_old_bytes_stay() {
    for unread in [false, true] {
        let (mut card, info, sectors) = five_sectors();
        let mut bad = Unread::new(&mut card, Vec::new());
        if unread {
            bad.fails = vec![(sectors[4], usize::MAX)];
        } else {
            bad.forgets = Some(sectors[4]);
        }
        overwrite_file(&mut bad, &info, GONE, b"the new one").expect("saved");
        let (entry, _, _) = find_file_in_root(&mut card, &info, GONE).expect("find");
        assert_eq!(
            file_holds(&mut card, &info, &entry, b"the new one"),
            Ok(true)
        );
        let mut is = vec![(true, true); 4];
        is.push((false, unread));
        assert_eq!(free_and_zero(&mut card, &info, &sectors), is);
    }
}

/// **A format reads each sector it wrote back, a failed read once more**: at
/// each of them, one failed read changes nothing and two fail the format.
/// Its writes are the same on every card, each sector once.
#[test]
fn a_format_reads_every_sector_back_and_a_failed_read_again() {
    let (_, info) = formatted();
    let end = info.data_start_sector + u32::from(info.sectors_per_cluster);
    let mut card = Memory::new(vec![[0x11u8; BLOCK_SIZE]; 128 * 1024]);
    let mut good = Unread::new(&mut card, Vec::new());
    do_format_fat32(&mut good).expect("format");
    let mut written: Vec<u32> = good.writes.iter().map(|w| w.0).collect();
    let writes = good.writes;
    written.sort_unstable();
    assert_eq!(written, (0..end).collect::<Vec<_>>());

    let mut once = Unread::new(&mut card, (0..end).map(|s| (s, 1)).collect());
    assert_eq!(do_format_fat32(&mut once), Ok(()));
    assert_eq!(once.failed, end as usize, "each was read back");
    assert!(once.writes == writes, "the same bytes to the same places");

    for sector in 0..end {
        let mut twice = Unread::new(&mut card, vec![(sector, 2)]);
        assert_eq!(
            do_format_fat32(&mut twice),
            Err(Fat32Error::Device(Error::Io)),
            "sector {sector}"
        );
    }
}
