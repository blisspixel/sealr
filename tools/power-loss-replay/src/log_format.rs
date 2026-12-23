//! Parser and bounded block-device image replayer for Linux `dm-log-writes`
//! and QEMU `blklogwrites` v1 logs.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};

pub const WRITE_LOG_MAGIC: u64 = 0x006a_7366_7773_6872;
pub const WRITE_LOG_VERSION: u64 = 1;
pub const LOG_FLUSH_FLAG: u64 = 1 << 0;
pub const LOG_FUA_FLAG: u64 = 1 << 1;
pub const LOG_DISCARD_FLAG: u64 = 1 << 2;
pub const LOG_MARK_FLAG: u64 = 1 << 3;
pub const LOG_FLAG_MASK: u64 = LOG_FLUSH_FLAG | LOG_FUA_FLAG | LOG_DISCARD_FLAG | LOG_MARK_FLAG;

const MIN_SECTOR_SIZE: u32 = 512;
const MAX_SECTOR_SIZE: u32 = 65_536;
const SUPER_BYTES: usize = 28;
const ENTRY_HEADER_BYTES: usize = 32;
const STREAM_CHUNK_BYTES: usize = 64 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LogSuper {
    pub magic: u64,
    pub version: u64,
    pub nr_entries: u64,
    pub sectorsize: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LogEntry {
    pub index: u64,
    pub sector: u64,
    pub nr_sectors: u64,
    pub flags: u64,
    pub data_len: u64,
    pub payload_offset: u64,
    pub payload_bytes: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedLog {
    pub superblock: LogSuper,
    pub entries: Vec<LogEntry>,
}

impl LogEntry {
    pub fn is_flush_boundary(&self) -> bool {
        self.flags & (LOG_FLUSH_FLAG | LOG_FUA_FLAG) != 0
    }
}

pub fn parse_log(log_file: &mut File, target_disk_len: u64) -> Result<ParsedLog, String> {
    let log_len = log_file
        .metadata()
        .map_err(|error| format!("stat write log failed: {error}"))?
        .len();
    log_file
        .seek(SeekFrom::Start(0))
        .map_err(|error| format!("seek write log superblock failed: {error}"))?;

    let mut super_buf = [0_u8; SUPER_BYTES];
    if log_len < u64::from(MIN_SECTOR_SIZE) {
        return Err(format!(
            "write log length {log_len} is smaller than minimum sector size {MIN_SECTOR_SIZE}"
        ));
    }
    log_file
        .read_exact(&mut super_buf)
        .map_err(|error| format!("read write log superblock failed: {error}"))?;

    let magic = le_u64(&super_buf[0..8]);
    let version = le_u64(&super_buf[8..16]);
    let nr_entries = le_u64(&super_buf[16..24]);
    let sectorsize = u32::from_le_bytes(super_buf[24..28].try_into().unwrap());
    if magic != WRITE_LOG_MAGIC {
        return Err(format!(
            "invalid write log magic 0x{magic:016x}; expected 0x{WRITE_LOG_MAGIC:016x}"
        ));
    }
    if version != WRITE_LOG_VERSION {
        return Err(format!("unsupported write log version {version}"));
    }
    if !sectorsize.is_power_of_two() || !(MIN_SECTOR_SIZE..=MAX_SECTOR_SIZE).contains(&sectorsize) {
        return Err(format!("unsupported write log sector size {sectorsize}"));
    }
    let sector_u64 = u64::from(sectorsize);
    if log_len < sector_u64 {
        return Err(format!(
            "write log length {log_len} is smaller than declared sector size {sectorsize}"
        ));
    }
    if !target_disk_len.is_multiple_of(sector_u64) {
        return Err(format!(
            "target image size {target_disk_len} is not aligned to log sector size {sectorsize}"
        ));
    }

    let mut offset = sector_u64;
    let mut entries = Vec::new();
    let mut index = 0_u64;
    // QEMU `blklogwrites` updates `nr_entries` periodically unless flushed cleanly or
    // `log-super-update-interval=1`, and hard power cut terminates the guest abruptly.
    // Still check that `log_len` covers every declared `nr_entries` AND stop cleanly
    // at EOF if extra entries were already appended, or accept exact `offset == log_len`.
    while offset < log_len {
        let header_end = offset
            .checked_add(sector_u64)
            .ok_or_else(|| "write log entry offset overflow".to_owned())?;
        if header_end > log_len {
            return Err(format!(
                "write log entry {index} header is truncated at offset {offset} (log len {log_len})"
            ));
        }
        log_file
            .seek(SeekFrom::Start(offset))
            .map_err(|error| format!("seek write log entry {index}: {error}"))?;
        let mut entry_buf = [0_u8; ENTRY_HEADER_BYTES];
        log_file
            .read_exact(&mut entry_buf)
            .map_err(|error| format!("read write log entry {index}: {error}"))?;
        let sector = le_u64(&entry_buf[0..8]);
        let nr_sectors = le_u64(&entry_buf[8..16]);
        let flags = le_u64(&entry_buf[16..24]);
        let data_len = le_u64(&entry_buf[24..32]);

        if flags & !LOG_FLAG_MASK != 0 {
            return Err(format!(
                "write log entry {index} carries unknown flags 0x{flags:x}"
            ));
        }

        let payload_offset = header_end;
        let payload_bytes = if flags & LOG_MARK_FLAG != 0 {
            if nr_sectors != 0 {
                return Err(format!(
                    "mark entry {index} unexpectedly specifies nr_sectors={nr_sectors}"
                ));
            }
            round_up_sector(data_len, sector_u64)?
        } else if flags & LOG_DISCARD_FLAG != 0 {
            if data_len != 0 {
                return Err(format!(
                    "discard entry {index} unexpectedly carries data_len={data_len}"
                ));
            }
            let end_byte = sector
                .checked_add(nr_sectors)
                .and_then(|end_sec| end_sec.checked_mul(sector_u64))
                .ok_or_else(|| format!("discard entry {index} overflows target bounds"))?;
            if end_byte > target_disk_len {
                return Err(format!(
                    "discard entry {index} reaches byte {end_byte} past disk length {target_disk_len}"
                ));
            }
            0
        } else if nr_sectors > 0 {
            if data_len != 0 {
                return Err(format!(
                    "write entry {index} unexpectedly carries data_len={data_len}"
                ));
            }
            let byte_len = nr_sectors
                .checked_mul(sector_u64)
                .ok_or_else(|| format!("write entry {index} byte length overflow"))?;
            let end_byte = sector
                .checked_mul(sector_u64)
                .and_then(|start| start.checked_add(byte_len))
                .ok_or_else(|| format!("write entry {index} target offset overflow"))?;
            if end_byte > target_disk_len {
                return Err(format!(
                    "write entry {index} reaches byte {end_byte} past disk length {target_disk_len}"
                ));
            }
            byte_len
        } else {
            if data_len != 0 {
                return Err(format!(
                    "zero-sector non-mark entry {index} carries data_len={data_len}"
                ));
            }
            0
        };

        let next_offset = payload_offset
            .checked_add(payload_bytes)
            .ok_or_else(|| "write log next offset overflow".to_owned())?;
        if next_offset > log_len {
            return Err(format!(
                "write log entry {index} payload is truncated at offset {payload_offset} (needed {payload_bytes}, log len {log_len})"
            ));
        }

        entries.push(LogEntry {
            index,
            sector,
            nr_sectors,
            flags,
            data_len,
            payload_offset,
            payload_bytes,
        });
        offset = next_offset;
        index = index
            .checked_add(1)
            .ok_or_else(|| "write log entry count overflow".to_owned())?;
    }

    if (entries.len() as u64) < nr_entries {
        return Err(format!(
            "write log superblock declares {nr_entries} entries, but only {} were present",
            entries.len()
        ));
    }

    Ok(ParsedLog {
        superblock: LogSuper {
            magic,
            version,
            nr_entries: entries.len() as u64,
            sectorsize,
        },
        entries,
    })
}

pub fn apply_entry_to_image(
    log_file: &mut File,
    image_file: &mut File,
    target_disk_len: u64,
    sectorsize: u32,
    entry: &LogEntry,
) -> Result<(), String> {
    if entry.flags & LOG_MARK_FLAG != 0 || entry.nr_sectors == 0 {
        return Ok(());
    }
    let sector_u64 = u64::from(sectorsize);
    let target_offset = entry
        .sector
        .checked_mul(sector_u64)
        .ok_or_else(|| "target byte offset overflow".to_owned())?;
    let total_bytes = entry
        .nr_sectors
        .checked_mul(sector_u64)
        .ok_or_else(|| "target byte count overflow".to_owned())?;
    let target_end = target_offset
        .checked_add(total_bytes)
        .ok_or_else(|| "target byte end overflow".to_owned())?;
    if target_end > target_disk_len {
        return Err(format!(
            "entry {} target range exceeds image size {target_disk_len}",
            entry.index
        ));
    }

    image_file
        .seek(SeekFrom::Start(target_offset))
        .map_err(|error| format!("seek target image failed: {error}"))?;

    if entry.flags & LOG_DISCARD_FLAG != 0 {
        let zeroes = vec![0_u8; STREAM_CHUNK_BYTES];
        let mut remaining = total_bytes;
        while remaining > 0 {
            let step = usize::try_from(remaining.min(STREAM_CHUNK_BYTES as u64))
                .expect("stream chunk fits usize");
            image_file
                .write_all(&zeroes[..step])
                .map_err(|error| format!("write discard zeroes failed: {error}"))?;
            remaining -= step as u64;
        }
        return Ok(());
    }

    log_file
        .seek(SeekFrom::Start(entry.payload_offset))
        .map_err(|error| format!("seek write log payload failed: {error}"))?;
    let mut buf = vec![0_u8; STREAM_CHUNK_BYTES];
    let mut remaining = entry.payload_bytes;
    while remaining > 0 {
        let step = usize::try_from(remaining.min(STREAM_CHUNK_BYTES as u64))
            .expect("stream chunk fits usize");
        log_file
            .read_exact(&mut buf[..step])
            .map_err(|error| format!("read write log payload failed: {error}"))?;
        image_file
            .write_all(&buf[..step])
            .map_err(|error| format!("write target image failed: {error}"))?;
        remaining -= step as u64;
    }
    Ok(())
}

fn round_up_sector(value: u64, sector_size: u64) -> Result<u64, String> {
    if value == 0 {
        return Ok(0);
    }
    value
        .checked_add(sector_size - 1)
        .map(|sum| (sum / sector_size) * sector_size)
        .ok_or_else(|| "mark data length overflowed sector alignment".to_owned())
}

fn le_u64(bytes: &[u8]) -> u64 {
    u64::from_le_bytes(bytes.try_into().unwrap())
}

#[cfg(test)]
pub(crate) fn write_synthetic_log(
    path: &std::path::Path,
    sectorsize: u32,
    ops: &[(u64, u64, u64, &[u8])],
) -> std::io::Result<()> {
    let sector_usize = sectorsize as usize;
    let mut file = File::create(path)?;
    let mut super_sec = vec![0_u8; sector_usize];
    super_sec[0..8].copy_from_slice(&WRITE_LOG_MAGIC.to_le_bytes());
    super_sec[8..16].copy_from_slice(&WRITE_LOG_VERSION.to_le_bytes());
    super_sec[16..24].copy_from_slice(&(ops.len() as u64).to_le_bytes());
    super_sec[24..28].copy_from_slice(&sectorsize.to_le_bytes());
    file.write_all(&super_sec)?;

    for &(sector, nr_sectors, flags, payload) in ops {
        let mut entry_sec = vec![0_u8; sector_usize];
        let data_len = if flags & LOG_MARK_FLAG != 0 {
            payload.len() as u64
        } else {
            0
        };
        entry_sec[0..8].copy_from_slice(&sector.to_le_bytes());
        entry_sec[8..16].copy_from_slice(&nr_sectors.to_le_bytes());
        entry_sec[16..24].copy_from_slice(&flags.to_le_bytes());
        entry_sec[24..32].copy_from_slice(&data_len.to_le_bytes());
        file.write_all(&entry_sec)?;
        if flags & LOG_MARK_FLAG != 0 {
            if !payload.is_empty() {
                file.write_all(payload)?;
                let rem = payload.len() % sector_usize;
                if rem != 0 {
                    file.write_all(&vec![0_u8; sector_usize - rem])?;
                }
            }
        } else if flags & LOG_DISCARD_FLAG == 0 && nr_sectors > 0 {
            assert_eq!(payload.len(), (nr_sectors as usize) * sector_usize);
            file.write_all(payload)?;
        }
    }
    file.flush()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    struct TempFile(PathBuf);
    impl TempFile {
        fn new(name: &str) -> Self {
            Self(crate::checker::unique_scratch_path(name))
        }
    }
    impl Drop for TempFile {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    #[test]
    fn parses_and_replays_write_flush_discard_and_mark_entries() {
        let log_path = TempFile::new("log");
        let img_path = TempFile::new("img");
        let disk_len = 4096_u64;
        std::fs::write(&img_path.0, vec![0xAA_u8; disk_len as usize]).unwrap();

        let w0 = vec![0x11_u8; 1024];
        let w1 = vec![0x22_u8; 512];
        write_synthetic_log(
            &log_path.0,
            512,
            &[
                (1, 2, 0, &w0),
                (0, 0, LOG_FLUSH_FLAG, &[]),
                (4, 1, LOG_DISCARD_FLAG | LOG_FUA_FLAG, &[]),
                (0, 0, LOG_MARK_FLAG, b"checkpoint-1"),
                (7, 1, 0, &w1),
            ],
        )
        .unwrap();

        let mut lf = File::open(&log_path.0).unwrap();
        let parsed = parse_log(&mut lf, disk_len).unwrap();
        assert_eq!(parsed.entries.len(), 5);
        assert!(!parsed.entries[0].is_flush_boundary());
        assert!(parsed.entries[1].is_flush_boundary());
        assert!(parsed.entries[2].is_flush_boundary());
        assert!(!parsed.entries[3].is_flush_boundary());
        assert!(!parsed.entries[4].is_flush_boundary());

        let mut img = File::options()
            .read(true)
            .write(true)
            .open(&img_path.0)
            .unwrap();
        for entry in &parsed.entries {
            apply_entry_to_image(&mut lf, &mut img, disk_len, 512, entry).unwrap();
        }
        drop(img);
        let final_bytes = std::fs::read(&img_path.0).unwrap();
        assert!(final_bytes[0..512].iter().all(|&b| b == 0xAA));
        assert!(final_bytes[512..1536].iter().all(|&b| b == 0x11));
        assert!(final_bytes[2048..2560].iter().all(|&b| b == 0x00));
        assert!(final_bytes[3584..4096].iter().all(|&b| b == 0x22));
    }

    #[test]
    fn rejects_invalid_magic_flags_truncation_and_oob_sector() {
        let log_path = TempFile::new("badlog");
        let w = vec![0x33_u8; 512];
        write_synthetic_log(&log_path.0, 512, &[(0, 1, 0, &w)]).unwrap();
        let valid = std::fs::read(&log_path.0).unwrap();

        // Corrupt magic
        let mut bad_magic = valid.clone();
        bad_magic[0] ^= 1;
        std::fs::write(&log_path.0, &bad_magic).unwrap();
        assert!(parse_log(&mut File::open(&log_path.0).unwrap(), 4096).is_err());

        // Unknown flag
        let mut bad_flag = valid.clone();
        bad_flag[512 + 16] = 0x80;
        std::fs::write(&log_path.0, &bad_flag).unwrap();
        assert!(parse_log(&mut File::open(&log_path.0).unwrap(), 4096).is_err());

        // Truncated payload
        std::fs::write(&log_path.0, &valid[..valid.len() - 1]).unwrap();
        assert!(parse_log(&mut File::open(&log_path.0).unwrap(), 4096).is_err());

        // Target disk smaller than written sector
        std::fs::write(&log_path.0, &valid).unwrap();
        assert!(parse_log(&mut File::open(&log_path.0).unwrap(), 0).is_err());

        // Superblock declaring 4096-byte sector on a 512-byte log file
        let mut short_4k = vec![0_u8; 512];
        short_4k[0..8].copy_from_slice(&WRITE_LOG_MAGIC.to_le_bytes());
        short_4k[8..16].copy_from_slice(&WRITE_LOG_VERSION.to_le_bytes());
        short_4k[16..24].copy_from_slice(&0_u64.to_le_bytes());
        short_4k[24..28].copy_from_slice(&4096_u32.to_le_bytes());
        std::fs::write(&log_path.0, &short_4k).unwrap();
        assert!(parse_log(&mut File::open(&log_path.0).unwrap(), 4096).is_err());

        // Nonzero data_len on write entry
        let mut nonzero_write = valid.clone();
        nonzero_write[512 + 24] = 1;
        std::fs::write(&log_path.0, &nonzero_write).unwrap();
        assert!(parse_log(&mut File::open(&log_path.0).unwrap(), 4096).is_err());

        // Nonzero data_len on discard entry
        let mut nonzero_discard = valid;
        nonzero_discard[512 + 16] = LOG_DISCARD_FLAG as u8;
        nonzero_discard[512 + 24] = 1;
        std::fs::write(&log_path.0, &nonzero_discard).unwrap();
        assert!(parse_log(&mut File::open(&log_path.0).unwrap(), 4096).is_err());
    }
}
