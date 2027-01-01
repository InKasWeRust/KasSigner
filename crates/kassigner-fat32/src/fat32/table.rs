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

// The FAT: one entry read or written (both copies), the FSInfo counts, a
// free cluster or a chain allocated, and a deleted or overwritten file's
// chain freed without taking a cluster another entry still names.

use super::*;

/// Read the FAT entry for `cluster`: the next cluster or an end-of-chain mark.
pub fn read_fat_entry<D: BlockDevice>(
    dev: &mut D,
    fat32: &Fat32Info,
    cluster: u32,
) -> Result<u32, Fat32Error> {
    if !fat32.is_data_cluster(cluster) {
        return Err(Fat32Error::Format("Cluster outside the volume"));
    }
    let (sector, offset) = fat32.fat_sector_for_cluster(cluster);
    let mut buf = [0u8; 512];
    dev.read(sector, &mut buf)?;
    // Unreachable: `offset` is `cluster * 4 % 512`, at most 508.
    if offset + 3 >= 512 {
        return Err(Fat32Error::Format("FAT offset out of range"));
    }
    let entry = u32::from_le_bytes([
        buf[offset],
        buf[offset + 1],
        buf[offset + 2],
        buf[offset + 3],
    ]);
    Ok(entry & 0x0FFF_FFFF) // mask upper 4 bits (reserved)
}

/// What a write says when the card gave two answers to the same question:
/// the sector to be changed, or what was to be changed in it.
pub(super) const MISREAD: &str = "Card misread, try again";

/// Read a sector of the root or of a FAT that is about to be changed and
/// written back whole, twice: a card can give a wrong block with nothing to
/// say so (a block of zeros has a right CRC), and written back, one would
/// take every other entry in it. The same wrong answer twice is not seen.
///
/// The caller then looks at what it changes: it must be what the walk or the
/// search before found there.
///
/// # Errors
///
/// `Format("Card misread, try again")` for two unlike answers; a device
/// error.
pub(super) fn read_to_change<D: BlockDevice>(
    dev: &mut D,
    sector: u32,
    buf: &mut [u8; 512],
) -> Result<(), Fat32Error> {
    dev.read(sector, buf)?;
    let mut again = [0u8; 512];
    dev.read(sector, &mut again)?;
    if *buf != again {
        return Err(Fat32Error::Format(MISREAD));
    }
    Ok(())
}

/// Read back a sector just written, asking again once if the card fails the
/// read. One sector at a time: some boards' controllers can still be taking
/// in what is left of a failed read, and here that is the same sector's.
///
/// # Errors
///
/// The device's, for the second failure.
pub(super) fn read_back<D: BlockDevice>(
    dev: &mut D,
    sector: u32,
) -> Result<[u8; 512], block::Error> {
    let mut back = [0u8; 512];
    if dev.read(sector, &mut back).is_err() {
        dev.read(sector, &mut back)?;
    }
    Ok(back)
}

/// Sectors any one root-directory walk may read before it gives up: 131,072
/// entries, far more than any card in use holds. In sectors, so the bound
/// is the same at every cluster size.
pub const MAX_DIR_SECTORS: u32 = 8192;

/// FAT32's mark for a bad cluster; above it, the end-of-chain marks. No data
/// cluster is numbered from here up, whatever a volume claims its size is.
pub(super) const BAD_CLUSTER: u32 = 0x0FFF_FFF7;

/// Advance a root-directory chain by one cluster, under the two bounds every
/// root walk needs. `Ok(None)` is end of chain. `Err` is a link outside the
/// data clusters (0 or 1 would read as cluster 2), more than
/// [`MAX_DIR_SECTORS`] walked (which ends any FAT loop with no visited
/// set), or a read error.
pub(super) fn next_dir_cluster<D: BlockDevice>(
    dev: &mut D,
    fat32: &Fat32Info,
    cluster: u32,
    sectors_walked: &mut u32,
) -> Result<Option<u32>, Fat32Error> {
    let next = read_fat_entry(dev, fat32, cluster)?;
    if next >= 0x0FFF_FFF8 {
        return Ok(None); // end of chain
    }
    if !fat32.is_data_cluster(next) {
        return Err(Fat32Error::Format("Bad FAT chain"));
    }
    *sectors_walked = sectors_walked.saturating_add(fat32.sectors_per_cluster as u32);
    if *sectors_walked > MAX_DIR_SECTORS {
        return Err(Fat32Error::Format("Circular FAT chain"));
    }
    Ok(Some(next))
}

/// [`next_dir_cluster`] for a walk that decides where to write: the link is
/// taken from two reads. A wrong one could lead into another file, whose bytes
/// would then be taken for the root's, and written over.
///
/// # Errors
///
/// `Format("Card misread, try again")` for a link that reads two ways; as
/// [`next_dir_cluster`].
pub(super) fn next_to_write<D: BlockDevice>(
    dev: &mut D,
    fat32: &Fat32Info,
    cluster: u32,
    sectors_walked: &mut u32,
) -> Result<Option<u32>, Fat32Error> {
    let mut again = *sectors_walked;
    let next = next_dir_cluster(dev, fat32, cluster, sectors_walked)?;
    if next_dir_cluster(dev, fat32, cluster, &mut again)? != next {
        return Err(Fat32Error::Format(MISREAD));
    }
    Ok(next)
}

/// What a write says of a card whose root it will not risk.
const DAMAGED: &str = "Damaged card, not written";

/// Refuse to write on a card whose first FAT does not say `cluster`, one of
/// the root's, is in use.
///
/// The allocator goes by that word: it would give the root's cluster to a
/// file, whose data would go over the entries. A walk need not have read it
/// to find an entry, or the end, in the root's last cluster. Every write
/// asks before its first; reading and listing do not, so a card so damaged
/// can still be rescued.
///
/// # Errors
///
/// `Format("Damaged card, not written")`; a device error.
pub(super) fn root_in_use<D: BlockDevice>(
    dev: &mut D,
    fat32: &Fat32Info,
    cluster: u32,
) -> Result<(), Fat32Error> {
    if in_use(read_fat_entry(dev, fat32, cluster)?) {
        Ok(())
    } else {
        Err(Fat32Error::Format(DAMAGED))
    }
}

/// [`root_in_use`] for the root's whole chain, before a file is written over
/// or deleted: freeing the old clusters walks all of it ([`keep_named`]),
/// after the entry has changed, and the new contents could be given a later
/// cluster of the root that the FAT calls free, with other files' entries in
/// it.
///
/// `found` is the sector the file's entry was found in, by a walk before this
/// one: it must be one of the root's, not a folder's that a wrong link led
/// to, where a file of the same name can be.
///
/// # Errors
///
/// `Format("Damaged card, not written")` for a chain that does not hold
/// together to its end; `Format("Card misread, try again")` for a `found`
/// that is not in it; a device error.
pub(super) fn whole_root_in_use<D: BlockDevice>(
    dev: &mut D,
    fat32: &Fat32Info,
    found: u32,
) -> Result<(), Fat32Error> {
    let mut cluster = fat32.root_cluster;
    let mut walked = 0u32;
    let mut held = false;
    loop {
        let base = fat32.cluster_to_sector(cluster);
        held |= (base..base + u32::from(fat32.sectors_per_cluster)).contains(&found);
        match next_dir_cluster(dev, fat32, cluster, &mut walked) {
            Ok(Some(next)) => cluster = next,
            Ok(None) if held => return Ok(()),
            Ok(None) => return Err(Fat32Error::Format(MISREAD)),
            Err(Fat32Error::Format(_)) => return Err(Fat32Error::Format(DAMAGED)),
            Err(e) => return Err(e),
        }
    }
}

/// Write a FAT entry. Writes to both FAT1 and FAT2.
pub fn write_fat_entry<D: BlockDevice>(
    dev: &mut D,
    fat32: &Fat32Info,
    cluster: u32,
    value: u32,
) -> Result<(), Fat32Error> {
    change_fat_entry(dev, fat32, cluster, |_| true, value)
}

/// [`write_fat_entry`], for a word a walk or a search has read: written over
/// only if it still is what `was` takes.
///
/// # Errors
///
/// `Format("Card misread, try again")` if it is not, neither FAT written; as
/// [`read_to_change`].
pub(super) fn change_fat_entry<D: BlockDevice>(
    dev: &mut D,
    fat32: &Fat32Info,
    cluster: u32,
    was: impl Fn(u32) -> bool,
    value: u32,
) -> Result<(), Fat32Error> {
    // Only for the volume's clusters: past the last, the sector is past FAT1.
    if !fat32.is_data_cluster(cluster) {
        return Err(Fat32Error::Format("Cluster outside the volume"));
    }
    let (sector, offset) = fat32.fat_sector_for_cluster(cluster);
    let mut buf = [0u8; 512];

    // Write FAT1
    read_to_change(dev, sector, &mut buf)?;
    let existing = u32::from_le_bytes([
        buf[offset],
        buf[offset + 1],
        buf[offset + 2],
        buf[offset + 3],
    ]);
    if !was(existing & 0x0FFF_FFFF) {
        return Err(Fat32Error::Format(MISREAD));
    }
    let new_val = (existing & 0xF000_0000) | (value & 0x0FFF_FFFF);
    let bytes = new_val.to_le_bytes();
    buf[offset] = bytes[0];
    buf[offset + 1] = bytes[1];
    buf[offset + 2] = bytes[2];
    buf[offset + 3] = bytes[3];
    dev.write(sector, &buf)?;

    // Write FAT2
    if fat32.num_fats > 1 {
        let fat2_sector = sector + fat32.fat_size_32;
        read_to_change(dev, fat2_sector, &mut buf)?;
        let existing2 = u32::from_le_bytes([
            buf[offset],
            buf[offset + 1],
            buf[offset + 2],
            buf[offset + 3],
        ]);
        let new_val2 = (existing2 & 0xF000_0000) | (value & 0x0FFF_FFFF);
        let bytes2 = new_val2.to_le_bytes();
        buf[offset] = bytes2[0];
        buf[offset + 1] = bytes2[1];
        buf[offset + 2] = bytes2[2];
        buf[offset + 3] = bytes2[3];
        dev.write(fat2_sector, &buf)?;
    }

    Ok(())
}

// The FSInfo sector: a free-cluster count and a next-free hint, which the
// specification says a driver must not trust. Nothing here decides by them;
// they are kept current for a computer, which shows free space from them.
// The BPB says where it is: [`Fat32Info::fsinfo_sector`].

/// Signature at the top of FSInfo, `RRaA`.
const FSINFO_LEAD_SIG: [u8; 4] = [0x52, 0x52, 0x61, 0x41];
/// Signature before the counters, `rrAa`.
const FSINFO_STRUC_SIG: [u8; 4] = [0x72, 0x72, 0x41, 0x61];

/// Adjust the free count by `delta` (negative to allocate, positive to free),
/// and make `next_free` the hint when it names a data cluster.
///
/// Errors are swallowed: FSInfo only caches the FAT, and must not fail an
/// allocation the FAT already holds.
fn update_fsinfo<D: BlockDevice>(dev: &mut D, fat32: &Fat32Info, delta: i32, next_free: u32) {
    let at = fat32.fsinfo_sector;
    let mut buf = [0u8; 512];
    if at == 0 || dev.read(at, &mut buf).is_err() {
        return;
    }
    // Only a sector that really is FSInfo: both signatures, as the first is
    // short enough to appear by accident.
    if buf[0..4] != FSINFO_LEAD_SIG || buf[484..488] != FSINFO_STRUC_SIG {
        return;
    }

    let free = u32::from_le_bytes([buf[488], buf[489], buf[490], buf[491]]);
    // 0xFFFF_FFFF means unknown, and stays so.
    if free != u32::MAX {
        let updated = if delta < 0 {
            free.saturating_sub(delta.unsigned_abs())
        } else {
            free.saturating_add(delta as u32)
        };
        buf[488..492].copy_from_slice(&updated.to_le_bytes());
    }

    if fat32.is_data_cluster(next_free) {
        buf[492..496].copy_from_slice(&next_free.to_le_bytes());
    }

    let _ = dev.write(at, &buf);
}

/// FSInfo's next-free hint, when the volume has an FSInfo sector and it names
/// a data cluster. Where a search may start, never what is free: the FAT
/// says that.
fn next_free_hint<D: BlockDevice>(dev: &mut D, fat32: &Fat32Info) -> Option<u32> {
    let mut buf = [0u8; 512];
    if fat32.fsinfo_sector == 0 || dev.read(fat32.fsinfo_sector, &mut buf).is_err() {
        return None;
    }
    if buf[0..4] != FSINFO_LEAD_SIG || buf[484..488] != FSINFO_STRUC_SIG {
        return None;
    }
    let hint = u32::from_le_bytes([buf[492], buf[493], buf[494], buf[495]]);
    fat32.is_data_cluster(hint).then_some(hint)
}

/// Allocate a free cluster. Scans FAT from `start_hint` and marks it as EOC.
/// Returns the allocated cluster number.
pub fn allocate_cluster<D: BlockDevice>(
    dev: &mut D,
    fat32: &Fat32Info,
    start_hint: u32,
) -> Result<u32, Fat32Error> {
    let max_cluster = fat32.alloc_limit();
    let mut buf = [0u8; 512];
    let mut last_sector = 0xFFFF_FFFFu32;

    // Scan from hint, then wrap around
    let mut cluster = if (2..max_cluster).contains(&start_hint) {
        start_hint
    } else {
        2
    };
    let start = cluster;
    loop {
        let (sector, offset) = fat32.fat_sector_for_cluster(cluster);
        if sector != last_sector {
            dev.read(sector, &mut buf)?;
            last_sector = sector;
        }
        let entry = u32::from_le_bytes([
            buf[offset],
            buf[offset + 1],
            buf[offset + 2],
            buf[offset + 3],
        ]);
        if (entry & 0x0FFF_FFFF) == 0 {
            // Free cluster found — mark as EOC
            change_fat_entry(dev, fat32, cluster, |word| word == 0, 0x0FFF_FFFF)?;
            // One fewer free, and the next search can start after this one.
            update_fsinfo(dev, fat32, -1, cluster + 1);
            return Ok(cluster);
        }
        cluster += 1;
        if cluster >= max_cluster {
            cluster = 2;
        }
        if cluster == start {
            return Err(Fat32Error::Format("Disk full"));
        }
    }
}

/// The room a write needs: so many free clusters, and the first and the last
/// of them. Every free cluster between those two is one, so no list is kept.
#[derive(Clone, Copy)]
pub(super) struct Room {
    pub(super) first: u32,
    last: u32,
    found: u32,
}

impl Room {
    const NONE: Self = Self {
        first: 0,
        last: 0,
        found: 0,
    };

    /// This and the free clusters from `from` up to `to`, until there are
    /// `count`.
    fn and<D: BlockDevice>(
        mut self,
        dev: &mut D,
        fat32: &Fat32Info,
        (from, to): (u32, u32),
        count: u32,
    ) -> Result<Self, Fat32Error> {
        let mut fat = FatCursor::new();
        let mut cluster = from;
        while self.found < count && cluster < to {
            if fat.link(dev, fat32, cluster, &mut 0)? == 0 {
                if self.found == 0 {
                    self.first = cluster;
                }
                self.last = cluster;
                self.found += 1;
            }
            cluster += 1;
        }
        Ok(self)
    }
}

/// Look for `count` free clusters. Writes nothing, so a save can be refused
/// for lack of room with the card as it was.
///
/// First fit from FSInfo's hint ([`next_free_hint`]) to the volume's end:
/// from cluster 2, a save on a nearly full card of 128 GB reads its whole
/// FAT, over a minute on the M5. With too few there, from cluster 2 up to
/// the hint; with still too few, on past the hint to the ones already
/// counted. The card is full only when the two together fall short, and its
/// FAT has then been read once.
///
/// # Errors
///
/// `Format("Disk full")`; a device error.
pub(super) fn find_room<D: BlockDevice>(
    dev: &mut D,
    fat32: &Fat32Info,
    count: u32,
) -> Result<Room, Fat32Error> {
    let end = fat32.alloc_limit();
    let hint = next_free_hint(dev, fat32).unwrap_or(2);
    let after = Room::NONE.and(dev, fat32, (hint, end), count)?;
    if after.found == count {
        return Ok(after);
    }
    let before = Room::NONE.and(dev, fat32, (2, hint), count)?;
    // Neither is over `count`, a file's clusters and one, so the sum fits.
    if before.found + after.found < count {
        return Err(Fat32Error::Format("Disk full"));
    }
    // Reads nothing more when there was enough before the hint.
    before.and(dev, fat32, (hint, end), count)
}

/// Make the free clusters of `room` a chain of `count`, and return its first.
/// They are the ones [`find_room`] found, less any taken since: the root's,
/// when it had to grow.
///
/// Each FAT sector touched is read and written once per copy. Sectors are
/// written highest first. The chain ascends, so a link points into its own
/// sector or a higher one: a power loss between writes leaves at most a
/// linked tail whose predecessors are still free, never a link into an
/// unclaimed cluster.
///
/// Only free words are written, and each sector is read twice before it goes
/// back, but one with nothing in it for the chain: a nearly full card can
/// have hundreds of those between the first cluster and the last.
///
/// # Errors
///
/// `Format("Card misread, try again")` for a sector that reads two ways, or
/// for other than `count` free clusters: the search was given a wrong
/// sector. The clusters linked by then are left used and named by nothing. A
/// device error.
pub(super) fn take_room<D: BlockDevice>(
    dev: &mut D,
    fat32: &Fat32Info,
    room: Room,
    count: u32,
) -> Result<u32, Fat32Error> {
    let Room { first, last, .. } = room;
    let entry = |buf: &[u8; 512], offset: usize| {
        u32::from_le_bytes([
            buf[offset],
            buf[offset + 1],
            buf[offset + 2],
            buf[offset + 3],
        ])
    };
    let mut buf = [0u8; 512];

    // From the last cluster's FAT sector down to the first's: the free
    // entries between `first` and `last` are the chain's, each linked to the
    // next, the last to end-of-chain. A mask of the patched
    // offsets copies the links to every FAT under its own top four bits.
    const PER_SECTOR: u32 = 512 / 4;
    let (low_sector, _) = fat32.fat_sector_for_cluster(first);
    let (mut sector, _) = fat32.fat_sector_for_cluster(last);
    let mut next = 0x0FFF_FFFFu32;
    let mut taken = 0u32;
    loop {
        let base = (sector - fat32.fat_start_sector) * PER_SECTOR;
        let lo = first.max(base);
        let hi = last.min(base + PER_SECTOR - 1);
        let mut links = [0u8; 512];
        dev.read(sector, &mut links)?;
        let found = links;
        let mut members = [0u32; PER_SECTOR as usize / 32];
        for c in (lo..=hi).rev() {
            let offset = ((c - base) * 4) as usize;
            let existing = entry(&links, offset);
            if existing & 0x0FFF_FFFF != 0 {
                continue;
            }
            let value = (existing & 0xF000_0000) | (next & 0x0FFF_FFFF);
            links[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
            members[(c - base) as usize / 32] |= 1 << ((c - base) % 32);
            next = c;
            taken += 1;
        }
        if members.iter().any(|&m| m != 0) {
            dev.read(sector, &mut buf)?;
            if buf != found {
                return Err(Fat32Error::Format(MISREAD));
            }
            dev.write(sector, &links)?;
            for fat_copy in 1..fat32.num_fats.max(1) as u32 {
                let target = sector + fat_copy * fat32.fat_size_32;
                read_to_change(dev, target, &mut buf)?;
                for i in 0..PER_SECTOR as usize {
                    if members[i / 32] & (1 << (i % 32)) == 0 {
                        continue;
                    }
                    let offset = i * 4;
                    let value =
                        (entry(&buf, offset) & 0xF000_0000) | (entry(&links, offset) & 0x0FFF_FFFF);
                    buf[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
                }
                dev.write(target, &buf)?;
            }
        }
        if sector == low_sector {
            break;
        }
        sector -= 1;
    }

    if taken != count {
        return Err(Fat32Error::Format(MISREAD));
    }

    // The whole chain in one adjustment, as its FAT writes are batched.
    update_fsinfo(dev, fat32, -(count as i32), last + 1);

    // The lowest one linked.
    Ok(next)
}

/// The most clusters one round of a delete or an overwrite frees: the list
/// a round checks against the card ([`keep_named`]) and frees, on the stack.
/// A file is freed in as many rounds as its size takes, up to
/// [`FREE_MOST`] clusters.
const FREE_MAX: usize = 64;

/// The most clusters one delete or overwrite frees, in rounds of
/// [`FREE_MAX`]: 2 MB at 512-byte clusters, the smallest, so the largest
/// file this device writes, a photo, can be freed whole on any card. It
/// bounds the sectors a delete zeroes and reads back; [`DELETE_READS`] bounds
/// what it reads besides. Past either, the rest of the file's clusters stay
/// used and named by nothing, as a cut delete leaves them, for a disk check
/// or a format to take back, and the caller is told ([`Erased::NotAll`]).
const FREE_MOST: u32 = 64 * FREE_MAX as u32;

/// The most sectors one delete or overwrite reads to free a file's old
/// clusters, all its rounds together: the file's own chain, and each time
/// [`keep_named`] walks the root and every chain its entries name. What
/// comes before is not in it, so the first round has its share whatever the
/// root's length: the entry found, one walk of the root, and the root's
/// chain followed ([`whole_root_in_use`]), a read a cluster. Nor are the
/// zeros read back ([`zero_cluster`]).
///
/// Each walk ends, but one jumping to another FAT sector at every link
/// costs a read a link, and as every read feeds the watchdog, a card made so
/// would hold a delete for hours. A root as long as any walked takes 16,384
/// reads at most, itself and its links, so the first round always has 16,000
/// left for the chains, which laid out in order take one for each 128
/// clusters. A round under way when this is reached frees what it has
/// already checked: 321 reads more at most.
pub const DELETE_READS: u32 = 32_768;

/// What a delete did with the file's old bytes. The file itself is off the
/// card's list either way.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[must_use]
pub enum Erased {
    /// Zeros were written over every cluster the file's size takes, and read
    /// back from each of its sectors.
    All,
    /// Not over all of them, or over none: more reads than
    /// [`DELETE_READS`], more clusters than [`FREE_MOST`], clusters another
    /// entry names, a chain that breaks before the file ends, or a sector
    /// that read back other bytes or could not be read. The rest may still
    /// hold its bytes.
    NotAll,
}

/// One FAT sector held while a walk stays in it, so a chain laid out in
/// order costs a read a sector, not a read a link.
pub(super) struct FatCursor {
    sector: Option<u32>,
    buf: [u8; 512],
}

impl FatCursor {
    pub(super) const fn new() -> Self {
        Self {
            sector: None,
            buf: [0; 512],
        }
    }

    /// The FAT's word for `cluster`, its upper four bits masked, as
    /// [`read_fat_entry`] reads it. `reads` goes up by one if a sector is
    /// read for it.
    pub(super) fn link<D: BlockDevice>(
        &mut self,
        dev: &mut D,
        fat32: &Fat32Info,
        cluster: u32,
        reads: &mut u32,
    ) -> Result<u32, Fat32Error> {
        if !fat32.is_data_cluster(cluster) {
            return Err(Fat32Error::Format("Cluster outside the volume"));
        }
        let (sector, offset) = fat32.fat_sector_for_cluster(cluster);
        if self.sector != Some(sector) {
            self.sector = None;
            *reads += 1;
            dev.read(sector, &mut self.buf)?;
            self.sector = Some(sector);
        }
        if offset + 3 >= 512 {
            return Err(Fat32Error::Format("FAT offset out of range"));
        }
        let word = u32::from_le_bytes([
            self.buf[offset],
            self.buf[offset + 1],
            self.buf[offset + 2],
            self.buf[offset + 3],
        ]);
        Ok(word & 0x0FFF_FFFF)
    }
}

/// Whether a FAT word says its cluster is in use: a link to another
/// cluster, or an end of chain. Zero is free, one is reserved, and from
/// `0x0FFF_FFF0` to the bad-cluster mark are reserved values and the mark.
fn in_use(word: u32) -> bool {
    (2..0x0FFF_FFF0).contains(&word) || word >= 0x0FFF_FFF8
}

/// Take out of `chain[..*n]`, clusters each with its FAT word, every one the
/// card still names: the root
/// directory's whole chain, and every cluster of every live entry in it, a
/// file's as many as its size takes and a folder's to its end.
///
/// The entry being deleted is already marked so, and an overwritten one
/// already names its new chain, so neither keeps its old clusters; a second
/// entry naming them, by damage or on purpose, does. Folders' contents are
/// not walked: this device writes everything to the root.
///
/// Every sector read goes into `reads`, the whole delete's count. At
/// [`DELETE_READS`] every cluster is kept (`*n` is zero): none is freed
/// whose owner was not looked for to the end.
fn keep_named<D: BlockDevice>(
    dev: &mut D,
    fat32: &Fat32Info,
    chain: &mut [(u32, u32); FREE_MAX],
    n: &mut usize,
    reads: &mut u32,
) -> Result<(), Fat32Error> {
    // `cluster` out of the list, if it is there.
    fn keep(chain: &mut [(u32, u32); FREE_MAX], n: &mut usize, cluster: u32) {
        if let Some(i) = chain[..*n].iter().position(|&(c, _)| c == cluster) {
            *n -= 1;
            chain[i] = chain[*n];
        }
    }
    let mut fat = FatCursor::new();
    let mut cluster = fat32.root_cluster;
    let mut buf = [0u8; 512];
    let mut sectors_walked = 0u32;
    let mut entries = true;
    loop {
        keep(chain, n, cluster);
        if entries {
            let base = fat32.cluster_to_sector(cluster);
            'sectors: for s in 0..fat32.sectors_per_cluster as u32 {
                if *reads >= DELETE_READS {
                    *n = 0;
                    return Ok(());
                }
                *reads += 1;
                dev.read(base + s, &mut buf)?;
                for i in 0..16 {
                    let off = i * 32;
                    if buf[off] == 0x00 {
                        // The last entry: the root's later clusters are
                        // still its own, and are kept as the walk goes on.
                        entries = false;
                        break 'sectors;
                    }
                    let Some(entry) = DirEntry::from_bytes(&buf[off..off + 32]) else {
                        continue;
                    };
                    if entry.attr & ATTR_VOLUME_ID != 0 {
                        continue;
                    }
                    let mut c = entry.first_cluster();
                    if entry.is_dir() {
                        let mut walked = 0u32;
                        while fat32.is_data_cluster(c) {
                            keep(chain, n, c);
                            if *reads >= DELETE_READS {
                                *n = 0;
                                return Ok(());
                            }
                            *reads += 1;
                            match next_dir_cluster(dev, fat32, c, &mut walked) {
                                Ok(Some(next)) => c = next,
                                _ => break,
                            }
                        }
                    } else {
                        // A loop is walked round once, not for as many steps
                        // as a size of gigabytes allows. Two numbers, no list:
                        // `mark` moves to the walk's cluster at every power of
                        // two steps, and the walk is back at it once it has
                        // been round the loop, every cluster of it kept.
                        let mut left = entry.file_size.div_ceil(fat32.cluster_bytes());
                        let (mut mark, mut power, mut lap) = (c, 1u32, 0u32);
                        while left > 0 && fat32.is_data_cluster(c) {
                            keep(chain, n, c);
                            left -= 1;
                            if *reads >= DELETE_READS {
                                *n = 0;
                                return Ok(());
                            }
                            c = fat.link(dev, fat32, c, reads)?;
                            if c == mark {
                                break;
                            }
                            lap += 1;
                            if lap == power {
                                (mark, power, lap) = (c, power.saturating_mul(2), 0);
                            }
                        }
                    }
                    if *n == 0 {
                        return Ok(());
                    }
                }
            }
        }
        if *reads >= DELETE_READS {
            *n = 0;
            return Ok(());
        }
        *reads += 1;
        match next_dir_cluster(dev, fat32, cluster, &mut sectors_walked)? {
            Some(next) => cluster = next,
            None => return Ok(()),
        }
    }
}

/// Free `entry`'s chain, as a delete frees a file's: as many clusters as its
/// size takes, no more, and none that the root or another entry in it still
/// names. Files inside folders are not looked at: on a damaged card, a
/// cluster this file's chain shares with one of them is zeroed and freed.
/// Says whether every cluster the size takes was zeroed, and read back so.
///
/// By size, as `read_file` takes a file: a chain running on past its file
/// (one damaged link, or a card written so) reaches another file's
/// clusters, and freeing them would lose that file, perhaps a seed backup,
/// to the next write.
///
/// Before any is freed, a cluster the root or a live entry in it names is
/// taken out ([`keep_named`]), so one damaged entry cannot free the root
/// and every backup. The walk stops at a cluster whose FAT word is not in
/// use (a free one is not freed twice, a bad mark stays), at a link back
/// into the chain, and at [`FREE_MOST`] clusters.
///
/// What is freed is zeroed first, and the zeros read back ([`zero_cluster`]):
/// a deleted file, or the old contents of one written over, are not left in
/// clusters the table calls free, for a recovery tool to read. From the
/// first whose zeros are not proved on, which clears `proved`, clusters are
/// zeroed and stay used. Only what this driver frees; a format writes a new
/// file system and leaves the data area as it was. A card keeps spare copies
/// of its own that no write reaches, so this is no proof the bytes are gone
/// from the chip.
///
/// A round takes, checks and frees up to [`FREE_MAX`] clusters, and the
/// next starts from the link it read before freeing, so the list stays on
/// the stack. A round whose clusters are all named by others ends the free.
/// An empty file frees nothing. A size short of its chain leaves the rest
/// used and named by nothing, as a cut delete does, for a disk check or a
/// format to take back.
pub(super) fn free_chain<D: BlockDevice>(
    dev: &mut D,
    fat32: &Fat32Info,
    entry: &DirEntry,
    proved: &mut bool,
) -> Result<Erased, Fat32Error> {
    // The file's clusters: what its size takes, as `read_file` reads them,
    // up to `FREE_MOST`.
    let size = entry.file_size.div_ceil(fat32.cluster_bytes());
    let mut left = size.min(FREE_MOST);
    let mut cluster = entry.first_cluster();
    let (mut freed, mut reads) = (0u32, 0u32);
    while left > 0 && reads < DELETE_READS {
        let full;
        (cluster, full) = free_round(
            dev,
            fat32,
            cluster,
            &mut left,
            (&mut freed, &mut reads),
            proved,
        )?;
        if !full {
            break;
        }
    }
    Ok(if freed == size {
        Erased::All
    } else {
        Erased::NotAll
    })
}

/// Zeros over every sector of `cluster`, a data cluster of this volume
/// ([`free_round`] takes no other), then each read back: a card can say it
/// took a write and not keep it. Other bytes, or a sector that cannot be
/// read, clear `proved`, and with it clear nothing more is read back: a card
/// can take a second or more to fail a read, and a file has up to
/// [`FREE_MOST`] clusters.
fn zero_cluster<D: BlockDevice>(
    dev: &mut D,
    fat32: &Fat32Info,
    cluster: u32,
    proved: &mut bool,
) -> Result<(), Fat32Error> {
    let zeros = [0u8; 512];
    let first = fat32.cluster_to_sector(cluster);
    let end = first
        .checked_add(u32::from(fat32.sectors_per_cluster))
        .ok_or(Fat32Error::Format("Cluster out of range"))?;
    for sector in first..end {
        dev.write(sector, &zeros)?;
    }
    for sector in first..end {
        *proved = *proved && read_back(dev, sector).is_ok_and(|back| back == zeros);
    }
    Ok(())
}

/// One round of [`free_chain`]: up to [`FREE_MAX`] of the `left` clusters
/// from `cluster`, while each is in use and none repeats; those the card
/// still names are kept, the rest freed. Returns the next round's start,
/// read before anything was freed, and whether there is a next round (this
/// one took a full list and tried to free some of it). `freed` and `reads` go
/// up by the clusters freed and the sectors read, but for the zeros read back;
/// `proved` is [`zero_cluster`]'s.
///
/// Each cluster's word is looked at again before a zero is written, and once
/// more as it is changed: a chain that a wrong sector gave could run into
/// another file.
///
/// # Errors
///
/// `Format("Card misread, try again")` for a word that is not what it was,
/// or as [`read_to_change`]; a device error. What was not freed by then
/// stays used and named by nothing, zeroed or not, as after a cut.
fn free_round<D: BlockDevice>(
    dev: &mut D,
    fat32: &Fat32Info,
    mut cluster: u32,
    left: &mut u32,
    (freed, reads): (&mut u32, &mut u32),
    proved: &mut bool,
) -> Result<(u32, bool), Fat32Error> {
    let mut chain = [(0u32, 0u32); FREE_MAX];
    let mut n = 0usize;
    // A cursor of the round's own: the last round's sector may hold words
    // it has since freed.
    let mut fat = FatCursor::new();
    while *left > 0 && n < FREE_MAX && fat32.is_data_cluster(cluster) {
        let next = fat.link(dev, fat32, cluster, reads)?;
        if !in_use(next) || chain[..n].iter().any(|&(c, _)| c == cluster) {
            break;
        }
        chain[n] = (cluster, next);
        n += 1;
        *left -= 1;
        cluster = next;
    }
    let full = n == FREE_MAX;
    if n == 0 {
        return Ok((cluster, false));
    }

    // None that the root directory or another file names.
    keep_named(dev, fat32, &mut chain, &mut n, reads)?;
    if n == 0 {
        return Ok((cluster, false));
    }

    let mut fat = FatCursor::new();
    for &(cluster, word) in &chain[..n] {
        if fat.link(dev, fat32, cluster, reads)? != word {
            return Err(Fat32Error::Format(MISREAD));
        }
    }

    // Their bytes first, while the table still calls them used: a cut here
    // leaves used clusters nothing names, zeroed or not, as a cut delete
    // does, and never a free cluster holding the file. From the first whose
    // zeros are not proved on, they stay used.
    let zeroed = n;
    n = 0;
    for &(cluster, _) in &chain[..zeroed] {
        zero_cluster(dev, fat32, cluster, proved)?;
        n += usize::from(*proved);
    }
    if n == 0 {
        return Ok((cluster, full));
    }

    // The rest freed a FAT sector at a time, two reads and one write each,
    // and the same in FAT2.
    let mut buf = [0u8; 512];
    let mut done = [false; FREE_MAX];
    let mut lowest = u32::MAX;
    for i in 0..n {
        if done[i] {
            continue;
        }
        let (fsector, _) = fat32.fat_sector_for_cluster(chain[i].0);
        *reads += 2;
        read_to_change(dev, fsector, &mut buf)?;
        let mut offs = [0usize; FREE_MAX];
        let mut n_offs = 0usize;
        for j in i..n {
            let (s, offset) = fat32.fat_sector_for_cluster(chain[j].0);
            if done[j] || s != fsector {
                continue;
            }
            if offset + 3 >= 512 {
                return Err(Fat32Error::Format("FAT offset out of range"));
            }
            let word = u32::from_le_bytes([
                buf[offset],
                buf[offset + 1],
                buf[offset + 2],
                buf[offset + 3],
            ]);
            if word & 0x0FFF_FFFF != chain[j].1 {
                return Err(Fat32Error::Format(MISREAD));
            }
            // The reserved high nibble kept, the value 0.
            buf[offset..offset + 4].copy_from_slice(&(word & 0xF000_0000).to_le_bytes());
            offs[n_offs] = offset;
            n_offs += 1;
            done[j] = true;
            lowest = lowest.min(chain[j].0);
        }
        dev.write(fsector, &buf)?;
        if fat32.num_fats > 1 {
            let fat2_sector = fsector + fat32.fat_size_32;
            *reads += 2;
            read_to_change(dev, fat2_sector, &mut buf)?;
            for &o in &offs[..n_offs] {
                let word = u32::from_le_bytes([buf[o], buf[o + 1], buf[o + 2], buf[o + 3]]);
                buf[o..o + 4].copy_from_slice(&(word & 0xF000_0000).to_le_bytes());
            }
            dev.write(fat2_sector, &buf)?;
        }
    }

    // The freed clusters go back to the count, and the lowest of them
    // becomes the search hint.
    *freed += n as u32;
    *reads += 1;
    update_fsinfo(dev, fat32, n as i32, lowest);
    Ok((cluster, full))
}
