use anyhow::{ensure, Context, Result};
use serde::Serialize;

use crate::check_volume::{strict_fixups, Stream, Volume};
use crate::parser::attributes::ATTR_DATA;
use crate::parser::error::{read_u16_le, read_u32_le, read_u64_le};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LogState {
    Empty,
    Clean,
    MayNeedReplay,
    Indeterminate,
}

#[derive(Serialize)]
pub struct LogReport {
    pub state: LogState,
    pub detail: String,
}

impl LogReport {
    pub(crate) fn state_str(&self) -> &'static str {
        match self.state {
            LogState::Empty => "empty",
            LogState::Clean => "clean",
            LogState::MayNeedReplay => "may_need_replay",
            LogState::Indeterminate => "indeterminate",
        }
    }
    pub(crate) fn state_detail(&self) -> Option<&str> {
        (!self.detail.is_empty()).then_some(self.detail.as_str())
    }
}

pub fn inspect(volume: &mut Volume) -> LogReport {
    inspect_stream(volume).unwrap_or_else(|error| LogReport {
        state: LogState::Indeterminate,
        detail: format!("{error:#}"),
    })
}

fn inspect_stream(volume: &mut Volume) -> Result<LogReport> {
    let record = volume.file_record(2).context("read $LogFile record")?;
    ensure!(record.header.is_in_use(), "$LogFile record is unused");
    let attr = record
        .named(ATTR_DATA, "")?
        .context("$LogFile DATA missing")?;
    let stream = Stream::single(&record, attr, &volume.boot)?;
    let mut bytes = vec![0; 512];
    volume.read_stream(&stream, 0, &mut bytes)?;
    if bytes.iter().all(|&byte| byte == 0xff) {
        bytes.resize(1024 * 1024, 0);
        for offset in (0..stream.len()).step_by(bytes.len()) {
            let count = (stream.len() - offset).min(bytes.len() as u64) as usize;
            volume.read_stream(&stream, offset, &mut bytes[..count])?;
            ensure!(
                bytes[..count].iter().all(|&byte| byte == 0xff),
                "$LogFile starts empty but has nonempty pages"
            );
        }
        return Ok(LogReport {
            state: LogState::Empty,
            detail: "$LogFile is filled with 0xff".into(),
        });
    }
    let page_size = u64::from(read_u32_le(&bytes, 16)?);
    ensure!(
        &bytes[..4] == b"RSTR"
            && (512..=65536).contains(&page_size)
            && page_size.is_power_of_two()
            && 2 * page_size <= stream.len(),
        "invalid or unsupported $LogFile restart header"
    );
    bytes.resize(page_size as usize, 0);
    let read = |volume: &mut Volume, bytes: &mut [u8], offset| -> Result<Restart> {
        volume.read_stream(&stream, offset, bytes)?;
        parse_restart(bytes, stream.len())
    };
    // Require both pages for a clean verdict. An unreadable newer page could change it.
    let first = read(volume, &mut bytes, 0).context("first $LogFile restart page")?;
    let second = read(volume, &mut bytes, page_size).context("second $LogFile restart page")?;
    ensure!(
        first.log_page_size == second.log_page_size && first.version == second.version,
        "$LogFile restart page geometry disagrees"
    );
    let latest = match first.lsn.cmp(&second.lsn) {
        std::cmp::Ordering::Less => second,
        std::cmp::Ordering::Greater => first,
        std::cmp::Ordering::Equal => {
            ensure!(
                first.clean == second.clean,
                "equal-LSN restart pages disagree"
            );
            first
        }
    };
    Ok(LogReport {
        state: if latest.clean {
            LogState::Clean
        } else {
            LogState::MayNeedReplay
        },
        detail: format!(
            "latest restart LSN {:#018x}, NTFS log format {}.{}",
            latest.lsn, latest.version.0, latest.version.1
        ),
    })
}

struct Restart {
    lsn: u64,
    clean: bool,
    log_page_size: u32,
    version: (u16, u16),
}

fn parse_restart(bytes: &mut [u8], stream_len: u64) -> Result<Restart> {
    ensure!(
        &bytes[..4] == b"RSTR" && read_u32_le(bytes, 16)? as usize == bytes.len(),
        "invalid restart page signature or size"
    );
    let log_page_size = read_u32_le(bytes, 20)?;
    let offset = usize::from(read_u16_le(bytes, 24)?);
    let version = (read_u16_le(bytes, 28)?, read_u16_le(bytes, 26)?);
    ensure!(
        matches!(version, (1, 1) | (2, 0))
            && (512..=65536).contains(&log_page_size)
            && log_page_size.is_power_of_two()
            && offset >= 32
            && offset.is_multiple_of(8)
            && offset <= bytes.len(),
        "unsupported $LogFile restart geometry or version"
    );
    strict_fixups(bytes, 30, offset)?;
    let area = &bytes[offset..];
    let clients = read_u16_le(area, 8)?;
    let free = read_u16_le(area, 10)?;
    let active = read_u16_le(area, 12)?;
    let flags = read_u16_le(area, 14)?;
    let length = usize::from(read_u16_le(area, 20)?);
    let client_offset = usize::from(read_u16_le(area, 22)?);
    let file_size = read_u64_le(area, 24)?;
    ensure!(
        length <= area.len()
            && client_offset >= 40
            && client_offset.is_multiple_of(8)
            && client_offset + usize::from(clients) * 160 <= length
            && (free == 0xffff || free < clients)
            && (active == 0xffff || active < clients)
            && file_size >= 2 * bytes.len() as u64
            && file_size <= stream_len
            && file_size.is_multiple_of(u64::from(log_page_size)),
        "invalid $LogFile restart area"
    );
    Ok(Restart {
        lsn: read_u64_le(area, 0)?,
        clean: active == 0xffff || flags & 2 != 0,
        log_page_size,
        version,
    })
}
