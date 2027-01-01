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

//! The card jobs against a card that lies once.
//!
//! A card that fails says so, and `tests/card.rs` has those. This one gives
//! one wrong block for a read, or says it took one write and forgets it, and
//! is honest before and after. The wrong answer is put at every read and at
//! every write of a save, an overwrite, a delete and a format in turn. After
//! each, an honest look at the card must find:
//!
//! - every other file, with its bytes, its space marked as used in both
//!   tables and its chain ending in an end mark;
//! - the new file, if the job said it was written;
//! - the old file or the new one whole, if an overwrite failed;
//! - none of a deleted file's bytes, if the job said they were erased;
//! - every sector a format writes, if it said it was done.
//!
//! What cannot hold is written out where it is let pass: the second table is
//! not read back after a save ([`UNLIKE`]).

use std::collections::HashMap;
use std::rc::Rc;

use kassigner_fat32::block::{BlockDevice, Error as BlockError, BLOCK_SIZE};
use kassigner_fat32::fat32::{
    allocate_cluster, find_file_in_root, list_root_dir, mount_fat32, read_fat_entry, Fat32Error,
    Fat32Info,
};
use kassigner_fw::card::{self, Error, Job, Kind, Outcome, Request};

type Block = [u8; BLOCK_SIZE];
/// A card's blocks; one that is not here holds zeros.
type Blocks = HashMap<u32, Block>;

/// What the card gives for the one read it lies about.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Wrong {
    Zeros,
    /// The block the read before it gave.
    Last,
    /// The block after the one asked for.
    Next,
    /// The block as it was before the card's last file was saved.
    Old,
    /// The block with a bit wrong in every 32 bytes that are in use: a list
    /// that still reads as one, of other names; a table with other links.
    Bits,
    /// The block with every link or end mark of a table, or every first
    /// cluster of a list, naming this cluster: another file's.
    Into(u32),
}

const WRONGS: [Wrong; 5] = [
    Wrong::Zeros,
    Wrong::Last,
    Wrong::Next,
    Wrong::Old,
    Wrong::Bits,
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Lie {
    None,
    /// The read of this number, from 0, is wrong.
    Read(usize, Wrong),
    /// The write of this number, from 0, is said to be taken and is not kept.
    Forget(usize),
}

/// A card that lies once.
#[derive(Clone)]
struct Lying {
    blocks: u32,
    /// The card as the job found it, and before its last file was saved.
    base: Rc<Blocks>,
    older: Rc<Blocks>,
    /// What the job wrote.
    kept: Blocks,
    lie: Lie,
    reads: usize,
    writes: usize,
    last: Block,
    /// The block the lie was about.
    about: Option<u32>,
    /// The first block of the clusters, after the tables.
    data_from: u32,
}

impl Lying {
    fn new(blocks: u32) -> Self {
        Self {
            blocks,
            base: Rc::default(),
            older: Rc::default(),
            kept: Blocks::new(),
            lie: Lie::None,
            reads: 0,
            writes: 0,
            last: [0; BLOCK_SIZE],
            about: None,
            data_from: 0,
        }
    }

    fn at(&self, block: u32) -> Block {
        let kept = self.kept.get(&block).or_else(|| self.base.get(&block));
        kept.copied().unwrap_or([0; BLOCK_SIZE])
    }

    /// The card as it is now, honest, its counts at zero; what it held
    /// before is its older self if `aged`.
    fn settled(&self, aged: bool) -> Self {
        let mut now = (*self.base).clone();
        now.extend(self.kept.iter().map(|(&k, &v)| (k, v)));
        let older = if aged { &self.base } else { &self.older };
        Self {
            base: Rc::new(now),
            older: Rc::clone(older),
            data_from: self.data_from,
            ..Self::new(self.blocks)
        }
    }

    /// The same card, about to lie.
    fn lying(&self, lie: Lie) -> Self {
        Self {
            lie,
            ..self.clone()
        }
    }
}

impl BlockDevice for Lying {
    fn blocks(&self) -> u32 {
        self.blocks
    }
    fn read(&mut self, block: u32, buf: &mut Block) -> Result<(), BlockError> {
        self.check_range(block, 1)?;
        *buf = self.at(block);
        if let Lie::Read(n, wrong) = self.lie {
            if n == self.reads {
                *buf = match wrong {
                    Wrong::Zeros => [0; BLOCK_SIZE],
                    Wrong::Last => self.last,
                    Wrong::Next => self.at(block + 1),
                    Wrong::Old => self.older.get(&block).copied().unwrap_or([0; BLOCK_SIZE]),
                    Wrong::Bits => {
                        let mut bits = *buf;
                        for b in bits.iter_mut().step_by(32).filter(|b| **b != 0) {
                            *b ^= 0x01;
                        }
                        bits
                    }
                    Wrong::Into(cluster) if block < self.data_from => {
                        let mut table = *buf;
                        for word in table.chunks_mut(4).filter(|w| **w != [0; 4]) {
                            word.copy_from_slice(&cluster.to_le_bytes());
                        }
                        table
                    }
                    Wrong::Into(cluster) => {
                        let mut list = *buf;
                        for entry in list.chunks_mut(32).filter(|e| e[0] != 0) {
                            entry[26..28].copy_from_slice(&(cluster as u16).to_le_bytes());
                        }
                        list
                    }
                };
                self.about = Some(block);
            }
        }
        self.reads += 1;
        self.last = *buf;
        Ok(())
    }
    fn write(&mut self, block: u32, data: &Block) -> Result<(), BlockError> {
        self.check_range(block, 1)?;
        if self.lie == Lie::Forget(self.writes) {
            self.about = Some(block);
        } else {
            self.kept.insert(block, *data);
        }
        self.writes += 1;
        Ok(())
    }
}

/// `job` on `card`, for `name` and `data`; `replace` says that a file of that
/// name may be written over.
fn run(card: &mut Lying, job: Job, name: &[u8; 11], data: &[u8], replace: bool) -> Outcome {
    let mut file = data.to_vec();
    let mut request = Request {
        name: *name,
        len: file.len(),
        file: &mut file,
        replace,
        names: &mut [],
        long: &mut [],
    };
    card::run(job, Kind::SdV2High, card, &mut request)
}

/// A file's bytes, no two files' or sectors' alike.
fn bytes_of(seed: u8, len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| (i as u8).wrapping_mul(31) ^ (i / 256) as u8 ^ seed.wrapping_mul(17) | 1)
        .collect()
}

fn numbered(n: usize) -> [u8; 11] {
    let mut name = *b"SD0000  KAS";
    name[2..6].copy_from_slice(format!("{n:04}").as_bytes());
    name
}

/// A card with files on it, as a job finds it.
struct Scene {
    what: &'static str,
    card: Lying,
    files: Vec<([u8; 11], Vec<u8>)>,
    /// The first and the last cluster of every file, and a folder's file.
    clusters: Vec<u32>,
    /// A file inside a folder, one cluster of it: nothing on the list names
    /// it, only the folder.
    inside: Option<u32>,
}

/// What the file inside the folder holds.
const INSIDE: Block = [0xAB; BLOCK_SIZE];

/// A card of `blocks` that this code formatted.
fn formatted(blocks: u32) -> Lying {
    let mut card = Lying::new(blocks);
    let out = run(&mut card, Job::Format, &numbered(0), &[], false);
    assert_eq!(out, Outcome::Formatted);
    card.data_from = mount_fat32(&mut card).expect("mount").data_start_sector;
    card.settled(false)
}

/// Puts a folder on the list, with a file in it; that file's cluster.
fn put_folder(card: &mut Lying) -> u32 {
    let info = mount_fat32(card).expect("mount");
    let folder = allocate_cluster(card, &info, 200).expect("room");
    let file = allocate_cluster(card, &info, 210).expect("room");
    let entry = |name: &[u8; 11], attr: u8, cluster: u32| {
        let mut entry = [0u8; 32];
        entry[..11].copy_from_slice(name);
        entry[11] = attr;
        entry[26..28].copy_from_slice(&(cluster as u16).to_le_bytes());
        entry
    };
    let mut held = [0u8; BLOCK_SIZE];
    held[..32].copy_from_slice(&entry(b"INSIDE  TXT", 0x20, file));
    held[28..32].copy_from_slice(&512u32.to_le_bytes());
    card.write(info.cluster_to_sector(folder), &held).unwrap();
    card.write(info.cluster_to_sector(file), &INSIDE).unwrap();
    let root = info.cluster_to_sector(info.root_cluster);
    let mut list = card.at(root);
    let end = (0..16).find(|i| list[i * 32] == 0).expect("a place") * 32;
    list[end..end + 32].copy_from_slice(&entry(b"FOLDER     ", 0x10, folder));
    card.write(root, &list).unwrap();
    file
}

/// Whether the file inside the folder is as it was.
fn inside_whole(card: &mut Lying, cluster: u32) -> Result<(), String> {
    let info = mount_fat32(card).map_err(|e| format!("does not mount: {e:?}"))?;
    if card.at(info.cluster_to_sector(cluster)) != INSIDE {
        return Err("the file inside the folder: other bytes".into());
    }
    match read_fat_entry(card, &info, cluster) {
        Ok(0x0FFF_FFFF) => Ok(()),
        word => Err(format!("the file inside the folder: {word:x?}")),
    }
}

/// Has the next search for room start at `hint`.
fn set_hint(card: &mut Lying, hint: u32) {
    let info = mount_fat32(card).expect("mount");
    let mut notes = card.at(info.fsinfo_sector);
    notes[492..496].copy_from_slice(&hint.to_le_bytes());
    card.write(info.fsinfo_sector, &notes).expect("hint");
}

/// The cards the jobs are tried on. The small one has clusters of one
/// sector, so its list grows a sector at a time and a file has a chain; the
/// large one has 64 sectors to a cluster, as a card of today.
fn scenes() -> Vec<Scene> {
    const SMALL: u32 = 0x0001_0400 + 1100;
    const LARGE: u32 = 8 << 20;
    let filled = |what, blocks, count: usize, hint: Option<u32>| {
        let mut card = formatted(blocks);
        let mut files = Vec::new();
        for n in 1..=count {
            let data = bytes_of(n as u8, if n % 3 == 0 { 1400 } else { 200 });
            let out = run(&mut card, Job::Write, &numbered(n), &data, false);
            assert_eq!(out, Outcome::Written, "{what}: file {n}");
            card = card.settled(true);
            files.push((numbered(n), data));
        }
        if let Some(hint) = hint {
            set_hint(&mut card, hint);
            card = card.settled(false);
        }
        Scene {
            what,
            card,
            files,
            clusters: Vec::new(),
            inside: None,
        }
    };
    let mut hole = filled("a deleted file's place free in the list", SMALL, 6, None);
    let (gone, _) = hole.files.remove(2);
    let out = run(&mut hole.card, Job::Delete, &gone, &[], false);
    assert_eq!(out, Outcome::Deleted);
    hole.card = hole.card.settled(true);
    let mut folder = filled("a file inside a folder", SMALL, 5, None);
    folder.inside = Some(put_folder(&mut folder.card));
    folder.card = folder.card.settled(true);
    let mut scenes = vec![
        filled("a few files", SMALL, 5, None),
        filled("the search for room from the start", SMALL, 5, Some(2)),
        filled("room across two sectors of the table", SMALL, 5, Some(126)),
        filled("one place left in the list", SMALL, 15, None),
        filled("a full list, which has to grow", SMALL, 16, None),
        // Its older self says that the list ends where it no longer does.
        filled("a list that has just grown", SMALL, 17, None),
        hole,
        folder,
        filled("a large card", LARGE, 5, None),
        filled("a large card, one place left in a sector", LARGE, 15, None),
    ];
    for scene in &mut scenes {
        let card = &mut scene.card.clone();
        let info = mount_fat32(card).expect("mount");
        for (name, data) in &scene.files {
            let first = find_file_in_root(card, &info, name)
                .unwrap()
                .0
                .first_cluster();
            let more = (data.len() as u32).div_ceil(info.cluster_bytes()) - 1;
            scene.clusters.extend([first, first + more]);
        }
        scene.clusters.extend(scene.inside);
        scene.clusters.dedup();
    }
    scenes
}

/// Whether an honest look finds `name` with `data`: its bytes, its space
/// used in both tables, its chain ending in an end mark. Why not, if not.
fn whole(card: &mut Lying, name: &[u8; 11], data: &[u8]) -> Result<(), String> {
    let info = mount_fat32(card).map_err(|e| format!("does not mount: {e:?}"))?;
    let mut out = vec![0u8; data.len() + 1];
    match card::read(card, name, &mut out) {
        Ok(n) if out[..n] == *data => {}
        Ok(n) => return Err(format!("other bytes, {n} of them")),
        Err(e) => return Err(format!("does not read: {e:?}")),
    }
    let (entry, _, _) = find_file_in_root(card, &info, name).expect("just read");
    let second = Fat32Info {
        fat_start_sector: info.fat_start_sector + info.fat_size_32,
        ..info.clone()
    };
    let mut cluster = entry.first_cluster();
    for left in (0..(data.len() as u32).div_ceil(info.cluster_bytes())).rev() {
        let word = read_fat_entry(card, &info, cluster).expect("a word");
        if word != read_fat_entry(card, &second, cluster).expect("a word") {
            return Err(UNLIKE.into());
        }
        if left == 0 && word < 0x0FFF_FFF8 {
            return Err(format!("the chain ends in {word:#x}"));
        }
        cluster = word;
    }
    Ok(())
}

/// Whether an honest look finds `name` on the list.
fn listed(card: &mut Lying, name: &[u8; 11]) -> bool {
    let info = mount_fat32(card).expect("mount");
    find_file_in_root(card, &info, name).is_ok()
}

/// How many files an honest look finds on the list.
fn on_the_list(card: &mut Lying) -> usize {
    let info = mount_fat32(card).expect("mount");
    let mut n = 0;
    list_root_dir(card, &info, |_| {
        n += 1;
        true
    })
    .expect("list");
    n
}

/// Every file of `files` whole.
fn all_whole(card: &mut Lying, files: &[([u8; 11], Vec<u8>)]) -> Result<(), String> {
    files.iter().try_for_each(|(name, data)| {
        whole(card, name, data).map_err(|why| format!("{}: {why}", String::from_utf8_lossy(name)))
    })
}

/// Every lie a job that makes this many reads and writes can be told.
fn lies(reads: usize, writes: usize) -> impl Iterator<Item = Lie> {
    let read = (0..reads).flat_map(|n| WRONGS.map(|w| Lie::Read(n, w)));
    read.chain((0..writes).map(Lie::Forget))
}

/// Runs `job` on every scene with every lie, and has `judge` look at the card
/// after. Fails with every case that is wrong, not only the first.
fn every_lie(
    job: impl Fn(&mut Lying, &Scene) -> Outcome,
    judge: impl Fn(&mut Lying, &Scene, Outcome, Lie) -> Result<(), String>,
) {
    let (mut wrong, mut tried) = (Vec::new(), 0);
    for scene in &scenes() {
        let mut honest = scene.card.lying(Lie::None);
        let out = job(&mut honest, scene);
        let (reads, writes) = (honest.reads, honest.writes);
        judge(&mut honest.settled(false), scene, out, Lie::None)
            .unwrap_or_else(|why| panic!("{}, no lie: {out:?}: {why}", scene.what));
        let into = (0..reads).flat_map(|n| {
            let clusters = scene.clusters.iter();
            clusters.map(move |&c| Lie::Read(n, Wrong::Into(c)))
        });
        for lie in lies(reads, writes).chain(into) {
            let mut card = scene.card.lying(lie);
            let out = job(&mut card, scene);
            tried += 1;
            let after = &mut card.settled(false);
            let inside = scene.inside.map_or(Ok(()), |c| inside_whole(after, c));
            if let Err(why) = inside.and_then(|()| judge(after, scene, out, lie)) {
                wrong.push(format!(
                    "{}, {lie:?} of block {:?}: {out:?}: {why}",
                    scene.what, card.about
                ));
            }
        }
    }
    assert!(tried > 0);
    assert!(
        wrong.is_empty(),
        "{} of {tried}:\n{}",
        wrong.len(),
        wrong.join("\n")
    );
}

const NEW: [u8; 11] = *b"NEWFILE KAS";

/// What [`whole`] says of a file whose words are not the same in the two
/// tables. By decision a save does not read the second one back, so for the
/// new file alone it is let pass: this unit and a computer read the first.
const UNLIKE: &str = "the tables disagree";

/// [`whole`], for a file just written.
fn saved(card: &mut Lying, name: &[u8; 11], data: &[u8]) -> Result<(), String> {
    whole(card, name, data).or_else(|why| if why == UNLIKE { Ok(()) } else { Err(why) })
}

/// The lengths a file is saved with: one sector, and several.
const LENGTHS: [usize; 2] = [200, 1800];

/// **A save on a card that lies once loses no other file, and is said to be
/// saved only if it is there.**
#[test]
fn a_save_loses_no_other_file_and_is_there_when_it_says_so() {
    for len in LENGTHS {
        let data = bytes_of(0xA5, len);
        every_lie(
            |card, _| run(card, Job::Write, &NEW, &data, false),
            |card, scene, out, lie| {
                all_whole(card, &scene.files)?;
                match out {
                    Outcome::Written => saved(card, &NEW, &data),
                    // Refused for a wrong read, no half of it is on the list.
                    // For a write that was lost it can be, as written.
                    _ if matches!(lie, Lie::Read(..)) && listed(card, &NEW) => {
                        saved(card, &NEW, &data)
                    }
                    _ => Ok(()),
                }
            },
        );
    }
}

/// **An overwrite on a card that lies once loses no other file, and leaves
/// the old one or the new one whole,** the new one if it says so.
#[test]
fn an_overwrite_loses_no_file_and_keeps_the_old_one_or_the_new() {
    for len in LENGTHS {
        for which in [0, 2] {
            let data = bytes_of(0xA5, len);
            every_lie(
                |card, scene| run(card, Job::Write, &scene.files[which].0, &data, true),
                |card, scene, out, _| {
                    let mut others = scene.files.clone();
                    let (name, old) = others.remove(which);
                    all_whole(card, &others)?;
                    let new = saved(card, &name, &data);
                    match out {
                        Outcome::Written => new,
                        _ => new.or_else(|new| {
                            whole(card, &name, &old)
                                .map_err(|old| format!("neither: new {new}; old {old}"))
                        }),
                    }
                },
            );
        }
    }
}

/// **A save whose name turns out to be taken writes over nothing** when
/// nobody agreed to it, whatever the card says of the name.
#[test]
fn a_taken_name_is_not_written_over_unless_agreed() {
    let data = bytes_of(0xA5, 200);
    every_lie(
        |card, scene| run(card, Job::Write, &scene.files[1].0, &data, false),
        |card, scene, out, _| {
            if out == Outcome::Written {
                return Err("written over".into());
            }
            let listed = on_the_list(card);
            if listed != on_the_list(&mut scene.card.clone()) {
                return Err(format!("{listed} on the list: two of one name"));
            }
            all_whole(card, &scene.files)
        },
    );
    // Honest, it is said by name, and nothing at all is written.
    let scene = &scenes()[0];
    let mut card = scene.card.clone();
    let out = run(&mut card, Job::Write, &scene.files[1].0, &data, false);
    assert_eq!(
        out,
        Outcome::Failed(Error::Filesystem("Name already in use"))
    );
    assert_eq!(card.writes, 0);
}

/// **A delete on a card that lies once loses no other file.**
#[test]
fn a_delete_loses_no_other_file() {
    for which in [0, 2] {
        every_lie(
            |card, scene| run(card, Job::Delete, &scene.files[which].0, &[], false),
            |card, scene, _, _| {
                let mut others = scene.files.clone();
                others.remove(which);
                all_whole(card, &others)
            },
        );
    }
}

/// **A delete that says the bytes are erased has left none**, whichever of
/// its reads is wrong or its writes forgotten, on a card of one sector to a
/// cluster and on one of 64.
///
/// A forgotten zero is told: the file is off the list, "not erased", and the
/// cluster that still has its bytes is not free. A forgotten mark on the list
/// is told too: the file is still named, so none of its space is freed. It is
/// on the list, whole. A wrong *read* gives neither.
#[test]
fn a_delete_that_says_erased_has_left_nothing() {
    let scenes = scenes();
    for (scene, zeroed) in [(&scenes[0], 3), (&scenes[8], 3)] {
        let (name, data) = &scene.files[2];
        let gone = |card: &mut Lying| {
            let info = mount_fat32(card).unwrap();
            let off = find_file_in_root(card, &info, name).err()
                == Some(Fat32Error::Format("File not found"));
            let first = info.data_start_sector;
            let left: Vec<u32> = (first..first + 1000)
                .filter(|&s| data.chunks(512).any(|c| card.at(s)[..c.len()] == *c))
                .collect();
            for s in &left {
                let cluster = 2 + (s - first) / u32::from(info.sectors_per_cluster);
                let word = read_fat_entry(card, &info, cluster).unwrap();
                assert_ne!(word, 0, "{}: old bytes in free space", scene.what);
            }
            (off, !left.is_empty())
        };
        let mut honest = scene.card.lying(Lie::None);
        assert_eq!(
            run(&mut honest, Job::Delete, name, &[], false),
            Outcome::Deleted
        );
        let (reads, writes) = (honest.reads, honest.writes);
        assert_eq!(gone(&mut honest.settled(false)), (true, false));

        let (mut listed, mut left) = (0, 0);
        for lie in lies(reads, writes) {
            let mut card = scene.card.lying(lie);
            let out = run(&mut card, Job::Delete, name, &[], false);
            let mut card = card.settled(false);
            match (out, gone(&mut card)) {
                (Outcome::Deleted, (true, false)) | (Outcome::Failed(_), _) => {}
                (Outcome::NotErased, (false, true)) => {
                    assert!(matches!(lie, Lie::Forget(_)), "{lie:?}");
                    assert_eq!(whole(&mut card, name, data), Ok(()));
                    listed += 1;
                }
                (Outcome::NotErased, (true, true)) if matches!(lie, Lie::Forget(_)) => left += 1,
                // A root misread as it was looked through for other owners,
                // or zeros misread as they were read back.
                (Outcome::NotErased, (true, _)) if matches!(lie, Lie::Read(..)) => {}
                other => panic!("{}, {lie:?}: {other:?}", scene.what),
            }
        }
        // One write marks the entry; the file has bytes in three sectors.
        assert_eq!((listed, left), (1, zeroed), "{}", scene.what);
    }
}

/// The same card with its volume in a partition, from `at` on.
fn partitioned(card: &Lying, at: u32) -> Lying {
    let mut moved = Lying::new(card.blocks + at);
    for (block, data) in card.base.iter() {
        moved.kept.insert(block + at, *data);
    }
    let mut table = [0u8; BLOCK_SIZE];
    table[446 + 4] = 0x0C;
    table[446 + 8..446 + 12].copy_from_slice(&at.to_le_bytes());
    table[446 + 12..446 + 16].copy_from_slice(&card.blocks.to_le_bytes());
    table[510..].copy_from_slice(&[0x55, 0xAA]);
    moved.kept.insert(0, table);
    moved.settled(false)
}

/// Boot sectors and tables that agree with themselves and are not the card's:
/// one number changed, or for a partition its start, to the spare copy of the
/// boot sector.
fn wrong_layouts(right: &Block) -> Vec<(&'static str, Block)> {
    let with = |at: usize, bytes: &[u8]| {
        let mut wrong = *right;
        wrong[at..at + bytes.len()].copy_from_slice(bytes);
        wrong
    };
    if right[0] == 0 {
        let start = u32::from_le_bytes(right[454..458].try_into().unwrap());
        return vec![(
            "the partition's start",
            with(454, &(start + 6).to_le_bytes()),
        )];
    }
    let table = u32::from_le_bytes(right[36..40].try_into().unwrap());
    vec![
        ("the list one cluster on", with(44, &[3])),
        ("the list two clusters on", with(44, &[4])),
        ("the first table later", with(14, &[33])),
        ("larger tables", with(36, &(table + 1).to_le_bytes())),
        ("one table", with(16, &[1])),
        ("larger clusters", with(13, &[right[13] * 2])),
        ("no free space notes", with(48, &[0])),
    ]
}

/// **A layout read wrong once writes nothing.** A save, an overwrite, a delete
/// and the card test read it twice before their first write. At every read of
/// it, each of the wrong layouts that still agree with themselves: before the
/// first write the job is refused with the card as it was. After it, only a
/// save's read-back reads it, and the save is then said to have failed though
/// the file is there.
#[test]
fn a_layout_read_wrong_once_loses_nothing() {
    /// The read of `block` of this number, from 0, gives `instead`.
    struct Layout {
        card: Lying,
        block: u32,
        nth: usize,
        instead: Block,
        seen: usize,
        before: bool,
    }
    impl BlockDevice for Layout {
        fn blocks(&self) -> u32 {
            self.card.blocks()
        }
        fn read(&mut self, block: u32, buf: &mut Block) -> Result<(), BlockError> {
            self.card.read(block, buf)?;
            if block == self.block {
                if self.seen == self.nth {
                    *buf = self.instead;
                    self.before = self.card.writes == 0;
                }
                self.seen += 1;
            }
            Ok(())
        }
        fn write(&mut self, block: u32, data: &Block) -> Result<(), BlockError> {
            self.card.write(block, data)
        }
    }
    let photo = [0u8; 200];
    let data = bytes_of(0xA5, 200);
    let mut plain = formatted(0x0001_0400 + 1100);
    let mut files = Vec::new();
    // A photo that begins with a zero is in the first cluster after the list:
    // taken for the list, it would look empty.
    for (name, data) in [
        (*b"PHOTO   JPG", photo.to_vec()),
        (numbered(1), bytes_of(1, 200)),
        (numbered(2), bytes_of(2, 1400)),
    ] {
        let out = run(&mut plain, Job::Write, &name, &data, false);
        assert_eq!(out, Outcome::Written);
        files.push((name, data));
    }
    let plain = plain.settled(false);
    let jobs = [
        ("save", Job::Write, NEW, false),
        ("overwrite", Job::Write, numbered(1), true),
        ("delete", Job::Delete, numbered(1), false),
        ("test", Job::Test, NEW, false),
    ];
    let mut tried = 0;
    for (what, card, blocks) in [
        ("no partition", plain.clone(), vec![0]),
        ("a partition", partitioned(&plain, 2048), vec![0, 2048]),
    ] {
        for (job, asked, name, replace) in jobs {
            for &block in &blocks {
                let honest = card.lying(Lie::None);
                let counted = {
                    let mut counting = Layout {
                        card: honest.clone(),
                        block,
                        nth: usize::MAX,
                        instead: [0; BLOCK_SIZE],
                        seen: 0,
                        before: false,
                    };
                    let mut file = data.clone();
                    let mut ask = Request {
                        name,
                        len: file.len(),
                        file: &mut file,
                        replace,
                        names: &mut [],
                        long: &mut [],
                    };
                    assert!(card::run(asked, Kind::SdV2High, &mut counting, &mut ask).ok());
                    counting.seen
                };
                assert!(counted >= 2, "{what}, {job}: read twice");
                for nth in 0..counted {
                    for (wrong, instead) in wrong_layouts(&honest.at(block)) {
                        let case = format!("{what}, {job}, block {block}, read {nth}: {wrong}");
                        let mut lying = Layout {
                            card: honest.clone(),
                            block,
                            nth,
                            instead,
                            seen: 0,
                            before: false,
                        };
                        let mut file = data.clone();
                        let mut ask = Request {
                            name,
                            len: file.len(),
                            file: &mut file,
                            replace,
                            names: &mut [],
                            long: &mut [],
                        };
                        let out = card::run(asked, Kind::SdV2High, &mut lying, &mut ask);
                        tried += 1;
                        let mut after = lying.card.settled(false);
                        if lying.before {
                            assert_eq!(
                                out,
                                Outcome::Failed(Error::Filesystem("Card misread, try again")),
                                "{case}"
                            );
                            assert_eq!(lying.card.writes, 0, "{case}");
                        }
                        for (file, held) in &files {
                            if *file == name && asked != Job::Test && !lying.before {
                                continue;
                            }
                            assert_eq!(whole(&mut after, file, held), Ok(()), "{case}: {out:?}");
                        }
                        if asked == Job::Write && !lying.before {
                            assert_eq!(whole(&mut after, &name, &data), Ok(()), "{case}: {out:?}");
                        }
                    }
                }
            }
        }
    }
    assert!(tried > 100, "{tried}");
}

/// **A format on a card that lies once and says it is done gives a card that
/// mounts, with an empty list,** on which a save is then kept.
#[test]
fn a_format_that_says_it_is_done_can_be_saved_to() {
    let scene = &scenes()[0];
    let data = bytes_of(0xA5, 1800);
    let mut honest = scene.card.lying(Lie::None);
    let format = |card: &mut Lying| run(card, Job::Format, &NEW, &[], false);
    assert_eq!(format(&mut honest), Outcome::Formatted);
    for lie in lies(honest.reads, honest.writes) {
        let mut card = scene.card.lying(lie);
        if format(&mut card) != Outcome::Formatted {
            continue;
        }
        let mut card = card.settled(false);
        assert_eq!(on_the_list(&mut card), 0, "{lie:?}");
        assert_eq!(
            run(&mut card, Job::Write, &NEW, &data, false),
            Outcome::Written,
            "{lie:?}"
        );
        assert_eq!(whole(&mut card, &NEW, &data), Ok(()), "{lie:?}");
    }
}

/// **A format that loses any one of its writes fails**, on a card whose every
/// sector it writes held something else, and says which part was lost.
#[test]
fn a_format_that_loses_any_write_fails() {
    let mut old = Lying::new(0x0001_0400 + 1100);
    let info = mount_fat32(&mut formatted(old.blocks)).unwrap();
    let end = info.data_start_sector + u32::from(info.sectors_per_cluster);
    for block in 0..end {
        old.kept.insert(block, [0x11; BLOCK_SIZE]);
    }
    let old = old.settled(false);
    let format = |card: &mut Lying| run(card, Job::Format, &NEW, &[], false);
    let mut honest = old.lying(Lie::None);
    assert_eq!(format(&mut honest), Outcome::Formatted);
    assert_eq!(honest.writes, end as usize, "each sector once");
    for n in 0..honest.writes {
        let mut card = old.lying(Lie::Forget(n));
        let out = format(&mut card);
        let about = card.about.expect("forgotten");
        let Outcome::Failed(Error::Filesystem(why)) = out else {
            panic!("block {about}: {out:?}");
        };
        assert!(why.starts_with("Verify "), "block {about}: {why}");
    }
}
