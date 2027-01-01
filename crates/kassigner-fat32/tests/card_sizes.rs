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

//! Formatting, saving, writing over and deleting on two sizes of card: 64 MB,
//! whose clusters are one sector, as `tests/fat32.rs` uses, and 32 GB, whose
//! clusters are 64, as a real card's are. What goes wrong past a cluster's
//! first sector shows only on the second.
//!
//! The card is not blank: every sector never written holds [`OLD`], as a
//! used card holds old files, so what should have been cleared and was not
//! is seen.

use std::collections::BTreeMap;

use kassigner_fat32::block::{BlockDevice, Error, BLOCK_SIZE};
use kassigner_fat32::fat32::{
    create_file, csd_by_block, csd_sectors, delete_file, derive_geometry, do_format_fat32,
    file_holds, find_file_in_root, list_root_dir, mount_fat32, overwrite_file, read_fat_entry,
    read_file, DirEntry, Erased, Fat32Error, Fat32Info, DELETE_READS,
};

/// What a sector holds before anything is written to it.
const OLD: u8 = 0xA5;

/// The two cards: sectors, and sectors a cluster.
const SIZES: [(u32, u32); 2] = [(131_072, 1), (62_333_952, 64)];

/// A used card, only the sectors written held.
#[derive(Clone)]
struct Card {
    blocks: BTreeMap<u32, [u8; BLOCK_SIZE]>,
    size: u32,
    /// A sector whose writes the card takes and does not keep.
    forgets: Option<u32>,
    /// Whether it says how large it is.
    says_size: bool,
}

impl Card {
    fn new(size: u32) -> Self {
        Self {
            blocks: BTreeMap::new(),
            size,
            forgets: None,
            says_size: true,
        }
    }

    fn sector(&self, at: u32) -> [u8; BLOCK_SIZE] {
        self.blocks.get(&at).copied().unwrap_or([OLD; BLOCK_SIZE])
    }

    /// The bytes of `clusters`, every sector of each.
    fn clusters(&self, info: &Fat32Info, clusters: &[u32]) -> Vec<u8> {
        clusters
            .iter()
            .map(|&c| info.cluster_to_sector(c))
            .flat_map(|first| first..first + u32::from(info.sectors_per_cluster))
            .flat_map(|s| self.sector(s))
            .collect()
    }

    /// Both FATs hold the same, sector by sector.
    fn fats_agree(&self, info: &Fat32Info, after: &str) {
        for s in info.fat_start_sector..info.fat_start_sector + info.fat_size_32 {
            assert!(
                self.sector(s) == self.sector(s + info.fat_size_32),
                "after {after}: FAT sector {s} and its copy differ"
            );
        }
    }
}

impl BlockDevice for Card {
    fn blocks(&self) -> u32 {
        if self.says_size {
            self.size
        } else {
            0
        }
    }

    fn read(&mut self, block: u32, buf: &mut [u8; BLOCK_SIZE]) -> Result<(), Error> {
        *buf = self.sector(block);
        Ok(())
    }

    fn write(&mut self, block: u32, data: &[u8; BLOCK_SIZE]) -> Result<(), Error> {
        assert!(block < self.size, "a write past the card");
        if self.forgets != Some(block) {
            self.blocks.insert(block, *data);
        }
        Ok(())
    }
}

/// A formatted card of `size` sectors and its volume.
fn formatted((size, spc): (u32, u32)) -> (Card, Fat32Info) {
    let mut card = Card::new(size);
    do_format_fat32(&mut card).expect("format");
    let info = mount_fat32(&mut card).expect("mount");
    assert_eq!(u32::from(info.sectors_per_cluster), spc);
    (card, info)
}

/// Bytes with no zero among them, `seed` making each file's its own.
fn bytes(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| (i * 7 + i / 509) as u8 ^ seed | 1)
        .collect()
}

/// A file's clusters, as many as its size takes.
fn chain(card: &mut Card, info: &Fat32Info, entry: &DirEntry) -> Vec<u32> {
    let mut chain = vec![entry.first_cluster()];
    while chain.len() < entry.file_size.div_ceil(info.cluster_bytes()) as usize {
        chain.push(read_fat_entry(card, info, chain[chain.len() - 1]).expect("link"));
    }
    chain
}

/// `name` holds `data`, and the end of its last cluster zeros, not what the
/// card held there before.
fn holds(card: &mut Card, info: &Fat32Info, name: &[u8; 11], data: &[u8], after: &str) {
    let (entry, _, _) = find_file_in_root(card, info, name).expect(after);
    let mut back = vec![0u8; data.len()];
    assert_eq!(read_file(card, info, &entry, &mut back), Ok(data.len()));
    assert!(back == data, "after {after}: {name:?} reads back");
    let clusters = chain(card, info, &entry);
    let raw = card.clusters(info, &clusters);
    assert!(raw[..data.len()] == *data);
    assert!(
        raw[data.len()..].iter().all(|&b| b == 0),
        "after {after}: old bytes behind {name:?}"
    );
}

/// The free count FSInfo gives.
fn free_count(card: &Card, info: &Fat32Info) -> u32 {
    let s = card.sector(info.fsinfo_sector);
    u32::from_le_bytes([s[488], s[489], s[490], s[491]])
}

/// **A formatted card is, byte by byte, what the FAT specification asks.**
/// The boot sector and its copy in sector 6, FSInfo and its copy in sector
/// 7, zeros in the rest of the reserved sectors, both FATs to their last
/// sector, and the whole of the root's cluster. Nothing past that is
/// written: a format leaves old data, as the unit says.
#[test]
fn a_formatted_card_is_right_byte_by_byte() {
    for (size, spc) in SIZES {
        let (card, _) = formatted((size, spc));
        let geo = derive_geometry(size).expect("geometry");
        assert_eq!(u32::from(geo.sectors_per_cluster), spc);

        let mut boot = [0u8; BLOCK_SIZE];
        boot[..11].copy_from_slice(b"\xEB\x58\x90MSDOS5.0");
        boot[11..13].copy_from_slice(&512u16.to_le_bytes()); // BPB_BytsPerSec
        boot[13] = spc as u8; // BPB_SecPerClus
        boot[14..16].copy_from_slice(&32u16.to_le_bytes()); // BPB_RsvdSecCnt
        boot[16] = 2; // BPB_NumFATs
        boot[21] = 0xF8; // BPB_Media
        boot[24..26].copy_from_slice(&63u16.to_le_bytes()); // BPB_SecPerTrk
        boot[26..28].copy_from_slice(&255u16.to_le_bytes()); // BPB_NumHeads
        boot[32..36].copy_from_slice(&geo.total_sectors.to_le_bytes()); // BPB_TotSec32
        boot[36..40].copy_from_slice(&geo.fat_size.to_le_bytes()); // BPB_FATSz32
        boot[44..48].copy_from_slice(&2u32.to_le_bytes()); // BPB_RootClus
        boot[48..50].copy_from_slice(&1u16.to_le_bytes()); // BPB_FSInfo
        boot[50..52].copy_from_slice(&6u16.to_le_bytes()); // BPB_BkBootSec
        boot[66] = 0x29; // BS_BootSig
        boot[67..71].copy_from_slice(b"\x4B\x53\x53\x00"); // BS_VolID
        boot[71..82].copy_from_slice(b"KASSIGNER  "); // BS_VolLab
        boot[82..90].copy_from_slice(b"FAT32   "); // BS_FilSysType
        boot[510..].copy_from_slice(&[0x55, 0xAA]);

        // The data area's clusters are numbered from 2, so the last is one
        // past their count, and all but the root's are free.
        let data = 32 + 2 * geo.fat_size;
        let clusters = (geo.total_sectors - data) / spc;
        let mut fsinfo = [0u8; BLOCK_SIZE];
        fsinfo[..4].copy_from_slice(b"RRaA");
        fsinfo[484..488].copy_from_slice(b"rrAa");
        fsinfo[488..492].copy_from_slice(&(clusters - 1).to_le_bytes());
        fsinfo[492..496].copy_from_slice(&3u32.to_le_bytes());
        fsinfo[510..].copy_from_slice(&[0x55, 0xAA]);

        // The media byte, then ends of chain for clusters 1 and 2.
        let mut fat = [0u8; BLOCK_SIZE];
        fat[..4].copy_from_slice(&0x0FFF_FFF8u32.to_le_bytes());
        fat[4..8].copy_from_slice(&0x0FFF_FFFFu32.to_le_bytes());
        fat[8..12].copy_from_slice(&0x0FFF_FFFFu32.to_le_bytes());

        for s in 0..data + spc {
            let expected = match s {
                0 | 6 => boot,
                1 | 7 => fsinfo,
                _ if s == 32 || s == 32 + geo.fat_size => fat,
                _ => [0; BLOCK_SIZE],
            };
            let got = card.sector(s);
            if let Some(at) = (0..BLOCK_SIZE).find(|&i| got[i] != expected[i]) {
                panic!(
                    "{size} sectors: sector {s}, byte {at}: {:#04X}, not {:#04X}",
                    got[at], expected[at]
                );
            }
        }
        assert_eq!(
            card.blocks.last_key_value().map(|(&s, _)| s),
            Some(data + spc - 1),
            "nothing past the root is written"
        );
    }
}

/// **A format reads back what the card must have kept**: with any one of
/// these sectors not kept, it fails and says which, and never reports a
/// card as formatted that is not.
#[test]
fn a_format_that_did_not_stick_is_refused() {
    for (size, _) in SIZES {
        let geo = derive_geometry(size).expect("geometry");
        let (one, two) = (32, 32 + geo.fat_size);
        for (sector, label) in [
            (0, "Verify BPB early"),
            (6, "Verify BPB backup"),
            (1, "Verify FSInfo"),
            (7, "Verify FSInfo backup"),
            (8, "Verify reserved"),
            (one, "Verify FAT1"),
            (two, "Verify FAT2"),
            (one + 1, "Verify FAT1 tail"),
            (two - 1, "Verify FAT1 tail"),
            (two + 1, "Verify FAT2 tail"),
            (two + geo.fat_size - 1, "Verify FAT2 tail"),
            (two + geo.fat_size, "Verify root"),
        ] {
            let mut card = Card::new(size);
            card.forgets = Some(sector);
            assert_eq!(
                do_format_fat32(&mut card),
                Err(Fat32Error::Format(label)),
                "sector {sector} of {size}"
            );
        }
    }
}

/// **What a delete reads back is not in its limit.** A file of more sectors
/// than [`DELETE_READS`], in clusters of 64, is erased whole and says so.
#[test]
fn what_a_delete_reads_back_does_not_count_against_its_limit() {
    let (mut card, info) = formatted(SIZES[1]);
    let sectors = DELETE_READS + 64;
    let data = vec![0x5A; sectors as usize * BLOCK_SIZE];
    let name = b"LARGE   BIN";
    let entry = create_file(&mut card, &info, name, &data).expect("create");
    let clusters = chain(&mut card, &info, &entry);
    assert_eq!(delete_file(&mut card, &info, name), Ok(Erased::All));
    assert!(card.clusters(&info, &clusters).iter().all(|&b| b == 0));
}

/// A card that does not say how large it is is not formatted, and nothing is
/// written to it: a guess would give a FAT of the wrong size.
#[test]
fn a_card_of_unknown_size_is_not_formatted() {
    let mut card = Card::new(SIZES[1].0);
    card.says_size = false;
    assert_eq!(
        do_format_fat32(&mut card),
        Err(Fat32Error::Format("Card capacity unknown"))
    );
    assert!(card.blocks.is_empty(), "nothing written");
}

/// **Every sector of what is freed is zeroed, and only that.** On both cards,
/// files of less than a sector to several clusters are saved, written over
/// and deleted between two that stay. After each step the files read back,
/// the end of each one's last cluster is zeros, the clusters given up are
/// zeros to their last sector, the free count moves by them, and the two
/// FATs are the same.
#[test]
fn saving_writing_over_and_deleting_leave_no_old_bytes() {
    for (size, spc) in SIZES {
        let cluster = spc as usize * BLOCK_SIZE;
        for (len, new) in [
            (300, 40),
            (cluster, 1),
            (cluster + 1, 3 * cluster),
            (3 * cluster - 7, cluster / 2 + 5),
            (3 * cluster, 0),
        ] {
            let what = |step: &str| format!("{step}, {len} then {new} bytes, {spc} sectors");
            let (mut card, info) = formatted((size, spc));
            let (before, after) = (bytes(2 * cluster - 9, 0x20), bytes(cluster + 9, 0x40));
            create_file(&mut card, &info, b"BEFORE  KAS", &before).expect("before");
            card.fats_agree(&info, &what("a save"));

            let old = bytes(len, 0x60);
            let free = free_count(&card, &info);
            let entry = create_file(&mut card, &info, b"BACKUP  KAS", &old).expect("backup");
            card.fats_agree(&info, &what("a save"));
            holds(&mut card, &info, b"BACKUP  KAS", &old, &what("a save"));
            let first = chain(&mut card, &info, &entry);
            assert_eq!(free_count(&card, &info), free - first.len() as u32);
            create_file(&mut card, &info, b"AFTER   KAS", &after).expect("after");
            card.fats_agree(&info, &what("a save after it"));

            let fresh = bytes(new, 0x80);
            overwrite_file(&mut card, &info, b"BACKUP  KAS", &fresh).expect("overwrite");
            card.fats_agree(&info, &what("a file written over"));
            let gone = card.clusters(&info, &first);
            assert_eq!(gone.len(), first.len() * cluster);
            assert!(
                gone.iter().all(|&b| b == 0),
                "{}",
                what("a file written over: old bytes left")
            );

            let (entry, _, _) = find_file_in_root(&mut card, &info, b"BACKUP  KAS").expect("find");
            let second = if new == 0 {
                Vec::new()
            } else {
                holds(&mut card, &info, b"BACKUP  KAS", &fresh, &what("over"));
                chain(&mut card, &info, &entry)
            };
            assert_eq!(
                delete_file(&mut card, &info, b"BACKUP  KAS"),
                Ok(Erased::All),
                "{}",
                what("a delete")
            );
            card.fats_agree(&info, &what("a delete"));
            assert!(
                card.clusters(&info, &second).iter().all(|&b| b == 0),
                "{}",
                what("a delete: old bytes left")
            );
            for &c in first.iter().chain(&second) {
                assert_eq!(read_fat_entry(&mut card, &info, c), Ok(0), "{c} free");
            }
            let kept = after.len().div_ceil(cluster) as u32;
            assert_eq!(free_count(&card, &info), free - kept);

            holds(&mut card, &info, b"BEFORE  KAS", &before, &what("all"));
            holds(&mut card, &info, b"AFTER   KAS", &after, &what("all"));
        }
    }
}

/// **The root grows by a cluster of zeros, in both FATs.** One file more
/// than fits its first cluster: the new cluster is cleared to its last
/// sector, linked in both FATs, and every file is listed, none of the
/// card's old bytes among them.
#[test]
fn a_root_grows_by_a_cleared_cluster_in_both_fats() {
    for (size, spc) in SIZES {
        let (mut card, info) = formatted((size, spc));
        let fits = spc * 16;
        let name = |i: u32| {
            let mut name = *b"F0000000KAS";
            name[1..8].copy_from_slice(format!("{i:07}").as_bytes());
            name
        };
        for i in 0..fits {
            create_file(&mut card, &info, &name(i), b"").expect("file");
        }
        let end = read_fat_entry(&mut card, &info, info.root_cluster);
        assert!(matches!(end, Ok(0x0FFF_FFF8..)), "one cluster, full");

        create_file(&mut card, &info, &name(fits), b"").expect("one more");
        card.fats_agree(&info, "the root grew");
        let grown = read_fat_entry(&mut card, &info, info.root_cluster).expect("link");
        let raw = card.clusters(&info, &[grown]);
        assert_eq!(raw[..11], name(fits));
        assert!(raw[32..].iter().all(|&b| b == 0), "the rest cleared");
        let mut listed = 0;
        list_root_dir(&mut card, &info, |_| {
            listed += 1;
            true
        })
        .expect("list");
        assert_eq!(listed, fits + 1);
    }
}

/// FSInfo's next-free hint, set.
fn set_hint(card: &mut Card, info: &Fat32Info, hint: u32) {
    let mut fsinfo = card.sector(info.fsinfo_sector);
    fsinfo[492..496].copy_from_slice(&hint.to_le_bytes());
    card.blocks.insert(info.fsinfo_sector, fsinfo);
}

/// Every free cluster marked used in both FATs but those of `free`.
fn fill_but(card: &mut Card, info: &Fat32Info, free: &[u32]) {
    let data = info.data_start_sector;
    let end = 2 + (info.total_sectors - data) / u32::from(info.sectors_per_cluster);
    for s in 0..end.div_ceil(128) {
        let at = info.fat_start_sector + s;
        let mut fat = card.sector(at);
        for c in (s * 128).max(2)..(s * 128 + 128).min(end) {
            let word = &mut fat[(c % 128) as usize * 4..][..4];
            if word == [0; 4] && !free.contains(&c) {
                word.copy_from_slice(&0x0FFF_FFFFu32.to_le_bytes());
            }
        }
        card.blocks.insert(at, fat);
        card.blocks.insert(at + info.fat_size_32, fat);
    }
}

/// The volume's clean-shutdown bit, in both FATs.
fn is_clean(card: &Card, info: &Fat32Info) -> bool {
    [0, info.fat_size_32]
        .iter()
        .all(|copy| card.sector(info.fat_start_sector + copy)[7] & 0x08 != 0)
}

/// **A save refused for lack of room writes nothing.** Not a sector of the
/// card changes, so one that asked for no check asks for none after: a new
/// file, one written over, and one for which the root has to grow, whose
/// cluster counts too. With just the room each needs, it is saved, and the
/// next one is refused.
#[test]
fn a_save_with_no_room_leaves_the_card_as_it_was() {
    let full = Err(Fat32Error::Format("Disk full"));
    for (size, spc) in SIZES {
        let cluster = spc as usize * BLOCK_SIZE;
        // The file's clusters; whether the root is full, so that it takes one
        // more; and whether the file is one written over.
        for (clusters, root_full, over) in [
            (1, false, false),
            (3, false, false),
            (3, false, true),
            (0, true, false),
            (1, true, false),
            (3, true, false),
        ] {
            let what = format!("{clusters} clusters, {spc} sectors, {root_full}, {over}");
            let (mut card, info) = formatted((size, spc));
            let old = bytes(cluster + 3, 0x20);
            create_file(&mut card, &info, b"OLD     KAS", &old).expect("old");
            if root_full {
                for i in 1..spc * 16 {
                    let mut name = *b"F0000000KAS";
                    name[1..8].copy_from_slice(format!("{i:07}").as_bytes());
                    create_file(&mut card, &info, &name, b"").expect("fill the root");
                }
            }
            let name = if over { b"OLD     KAS" } else { b"NEW     KAS" };
            let data = bytes(clusters * cluster, 0x40);
            let needs = clusters + usize::from(root_full);
            // Apart, so that the search has to pass over used ones.
            let room: Vec<u32> = (0..needs as u32).map(|i| 700 + 131 * i).collect();
            for hint in [2, 701, 0xFFFF_FFFF] {
                let mut short = card.clone();
                fill_but(&mut short, &info, &room[1..]);
                set_hint(&mut short, &info, hint);
                assert!(is_clean(&short, &info));
                let before = short.blocks.clone();
                assert_eq!(
                    overwrite_file(&mut short, &info, name, &data),
                    full,
                    "{what}"
                );
                assert!(short.blocks == before, "{what}, hint {hint}: written to");

                let mut enough = card.clone();
                fill_but(&mut enough, &info, &room);
                set_hint(&mut enough, &info, hint);
                assert_eq!(
                    overwrite_file(&mut enough, &info, name, &data),
                    Ok(()),
                    "{what}, hint {hint}"
                );
                enough.fats_agree(&info, &what);
                assert!(is_clean(&enough, &info), "{what}");
                if clusters > 0 {
                    holds(&mut enough, &info, name, &data, &what);
                }
                if !over {
                    holds(&mut enough, &info, b"OLD     KAS", &old, &what);
                    let before = enough.blocks.clone();
                    let more = create_file(&mut enough, &info, b"MORE    KAS", b"x");
                    assert_eq!(more.map(|_| ()), full, "{what}: then full");
                    assert!(enough.blocks == before, "{what}: then written to");
                }
            }
        }
    }
}

/// **A root that grows takes its cluster from the room found**, not from
/// free ones elsewhere: the file's chain would then have one cluster more
/// than its size. Here there is room to spare on both sides of the hint. The
/// root takes the first after it and the file the ones that follow; the free
/// count goes down by as many, and what is left is still free.
#[test]
fn a_growing_root_takes_its_cluster_from_the_room_found() {
    for (size, spc) in SIZES {
        let cluster = spc as usize * BLOCK_SIZE;
        let (mut card, info) = formatted((size, spc));
        let name = |i: u32| {
            let mut name = *b"F0000000KAS";
            name[1..8].copy_from_slice(format!("{i:07}").as_bytes());
            name
        };
        for i in 0..spc * 16 {
            create_file(&mut card, &info, &name(i), b"").expect("fill the root");
        }
        let free: Vec<u32> = (0..8).chain(1000..1010).map(|i| 700 + 3 * i).collect();
        fill_but(&mut card, &info, &free);
        set_hint(&mut card, &info, free[8]);
        let count = free_count(&card, &info);

        let data = bytes(4 * cluster - 9, 0x55);
        let entry = create_file(&mut card, &info, b"NEW     KAS", &data).expect("save");
        let what = format!("{spc} sectors");
        let grown = read_fat_entry(&mut card, &info, info.root_cluster);
        assert_eq!(grown, Ok(free[8]), "{what}: the root's");
        assert_eq!(chain(&mut card, &info, &entry), free[9..13], "{what}");
        let end = read_fat_entry(&mut card, &info, free[12]);
        assert_eq!(end, Ok(0x0FFF_FFFF), "{what}: the end");
        holds(&mut card, &info, b"NEW     KAS", &data, &what);
        card.fats_agree(&info, &what);
        assert_eq!(free_count(&card, &info), count - 5, "{what}");
        for &c in free[..8].iter().chain(&free[13..]) {
            assert_eq!(read_fat_entry(&mut card, &info, c), Ok(0), "{what}: {c}");
        }
    }
}

/// **A file can take its room from both sides of the hint.** There is not
/// enough after it, nor before it, but there is in all: the chain rises from
/// the clusters before the hint to those after it, the file reads back, the
/// files between are as they were, and the FATs are the same.
#[test]
fn a_chain_takes_room_from_both_sides_of_the_hint() {
    for (size, spc) in SIZES {
        let cluster = spc as usize * BLOCK_SIZE;
        let (mut card, info) = formatted((size, spc));
        let files: Vec<([u8; 11], Vec<u8>)> = (0..5u8)
            .map(|i| {
                let mut name = *b"KEPT0   KAS";
                name[4] += i;
                (name, bytes(2 * cluster - usize::from(i), 0x11 * i))
            })
            .collect();
        for (name, data) in &files {
            create_file(&mut card, &info, name, data).expect("kept");
        }
        // The second one goes: a hole of two clusters between two files.
        let (hole, _, _) = find_file_in_root(&mut card, &info, &files[1].0).expect("hole");
        let hole = chain(&mut card, &info, &hole);
        assert_eq!(delete_file(&mut card, &info, &files[1].0), Ok(Erased::All));
        let high = [40_000, 40_001, 40_500];
        let all: Vec<u32> = hole.iter().chain(&high).copied().collect();
        fill_but(&mut card, &info, &all);

        for (hint, clusters) in [
            (39_000, 4),
            (39_000, 5),
            (40_001, 4),
            (40_500, 5),
            (40_501, 5),
        ] {
            let what = format!("hint {hint}, {clusters} clusters, {spc} sectors");
            let mut card = card.clone();
            set_hint(&mut card, &info, hint);
            let data = bytes(clusters * cluster - 5, 0x77);
            let entry = create_file(&mut card, &info, b"BOTH    KAS", &data).expect(&what);
            assert_eq!(chain(&mut card, &info, &entry), all[..clusters], "{what}");
            let end = read_fat_entry(&mut card, &info, all[clusters - 1]);
            assert_eq!(end, Ok(0x0FFF_FFFF), "{what}: the end");
            card.fats_agree(&info, &what);
            holds(&mut card, &info, b"BOTH    KAS", &data, &what);
            for (name, data) in files.iter().filter(|(n, _)| *n != files[1].0) {
                holds(&mut card, &info, name, data, &what);
            }
        }
    }
}

/// A card as a driver reaches it: a block-addressed card takes the command's
/// argument as a sector, so a driver that sends byte addresses finds sector 0
/// and, for every other, the sector 512 times further on.
struct Addressed<'c> {
    card: &'c mut Card,
    by_block: bool,
}

impl Addressed<'_> {
    fn argument(&self, block: u32) -> Result<u32, Error> {
        let blocks = self.card.size;
        let argument = if self.by_block {
            Some(block)
        } else {
            block.checked_mul(512)
        };
        argument
            .filter(|&a| a < blocks)
            .ok_or(Error::OutOfRange { block, blocks })
    }
}

impl BlockDevice for Addressed<'_> {
    fn blocks(&self) -> u32 {
        self.card.blocks()
    }

    fn read(&mut self, block: u32, buf: &mut [u8; BLOCK_SIZE]) -> Result<(), Error> {
        let argument = self.argument(block)?;
        self.card.read(argument, buf)
    }

    fn write(&mut self, block: u32, data: &[u8; BLOCK_SIZE]) -> Result<(), Error> {
        let argument = self.argument(block)?;
        self.card.write(argument, data)
    }

    // One command for the run: only where it starts goes through the kind.
    fn read_many(&mut self, block: u32, out: &mut [u8]) -> Result<(), Error> {
        let argument = self.argument(block)?;
        self.card.read_many(argument, out)
    }

    fn write_many(&mut self, block: u32, data: &[u8]) -> Result<(), Error> {
        let argument = self.argument(block)?;
        self.card.write_many(argument, data)
    }
}

/// **A wrong kind is worse than a card that does not mount.** The unit puts
/// the boot sector at sector 0, which reads right under either kind, so its
/// own card mounts under the wrong one. A format under it fails its own check
/// on a used card, but only after it has written a second volume at the wrong
/// sectors, which a format under the right kind leaves there. The next wrong
/// kind saves into that one: a backup of one block says done, reads back
/// right, and is gone once the kind is right.
///
/// Before, the kind came from bit 30 of the OCR, here read wrong. After, it
/// comes from the CSD, and the same card keeps the save.
#[test]
fn a_save_under_the_wrong_kind_is_lost_and_the_csd_gives_the_right_one() {
    /// Powered up, and bit 30 read as zero from a card that sent a one.
    const OCR: u32 = 0x80FF_8000;
    const NAME: &[u8; 11] = b"SEED    KAS";
    let sectors = csd_sectors(&SDHC_8GB).expect("size");
    let before = OCR & (1 << 30) != 0;
    let after = csd_by_block(&SDHC_8GB).expect("kind");
    assert!(!before && after, "they disagree, and the CSD is right");

    let mut card = Card::new(sectors);
    let mut wrong = Addressed {
        card: &mut card,
        by_block: before,
    };
    assert!(do_format_fat32(&mut wrong).is_err(), "caught, but written");
    do_format_fat32(&mut card).expect("format under the right kind");

    let data = bytes(300, 3);
    for (by_block, kept) in [(before, false), (after, true)] {
        let mut card = card.clone();
        let mut driver = Addressed {
            card: &mut card,
            by_block,
        };
        let info = mount_fat32(&mut driver).expect("mounts under either kind");
        create_file(&mut driver, &info, NAME, &data).expect("the save says done");
        let (entry, _, _) = find_file_in_root(&mut driver, &info, NAME).expect("find");
        let holds = file_holds(&mut driver, &info, &entry, &data);
        assert_eq!(holds, Ok(true), "and reads back right");

        // The card as it is, in a computer or in the unit after a restart.
        let info = mount_fat32(&mut card).expect("mount");
        let found = find_file_in_root(&mut card, &info, NAME)
            .and_then(|(entry, _, _)| file_holds(&mut card, &info, &entry, &data));
        let expected = if kept {
            Ok(true)
        } else {
            Err(Fat32Error::Format("File not found"))
        };
        assert_eq!(found, expected, "by block: {by_block}");
    }
}

/// An 8 GB SDHC card's CSD, structure 1. The last byte, its CRC, is the
/// driver's to check.
const SDHC_8GB: [u8; 16] = [
    0x40, 0x0E, 0x00, 0x32, 0x5B, 0x59, 0x00, 0x00, 0x3B, 0x37, 0x7F, 0x80, 0x0A, 0x40, 0x40, 0x01,
];

/// A 1 GB standard capacity card's, structure 0.
const SD_1GB: [u8; 16] = [
    0x00, 0x26, 0x00, 0x32, 0x5F, 0x59, 0x83, 0xC8, 0xBE, 0xFB, 0xCF, 0xFF, 0x92, 0x40, 0x40, 0x01,
];

#[test]
fn the_csd_says_how_a_card_is_addressed() {
    assert_eq!(csd_by_block(&SDHC_8GB), Ok(true));
    assert_eq!(csd_sectors(&SDHC_8GB), Ok(15_523_840));
    assert_eq!(csd_by_block(&SD_1GB), Ok(false));
    assert_eq!(csd_sectors(&SD_1GB), Ok(1_984_000));

    // A size past 32 bits is unknown; how the card is addressed is not.
    let mut largest = SDHC_8GB;
    largest[7..10].copy_from_slice(&[0x3F, 0xFF, 0xFF]);
    assert!(csd_sectors(&largest).is_err());
    assert_eq!(csd_by_block(&largest), Ok(true));
}

/// Neither kind is guessed: not for structures 2 and 3, and not for a line
/// stuck low, whose zeros carry a right CRC and structure 0.
#[test]
fn a_csd_that_is_not_understood_gives_no_kind() {
    for structure in [2u8, 3] {
        let mut csd = SDHC_8GB;
        csd[0] = structure << 6;
        assert!(csd_by_block(&csd).is_err(), "structure {structure}");
    }
    assert!(csd_by_block(&[0x00; 16]).is_err());
    assert!(csd_by_block(&[0xFF; 16]).is_err());
}
