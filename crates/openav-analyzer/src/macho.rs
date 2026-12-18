//! Bounds-checked Mach-O (thin and universal) header inspection.

use serde::Serialize;

use crate::bytes::{u32_be, u32_le, u64_be, u64_le};
use crate::error::AnalysisError;
use crate::indicator::{Indicator, IndicatorKind};

const MAX_ARCHITECTURES: u32 = 32;
const MAX_LOAD_COMMANDS: u32 = 10_000;
const MAX_PARSED_COMMANDS: u32 = 256;
const MAX_SEGMENTS: usize = 64;
const LOAD_COMMAND_MIN_SIZE: u32 = 8;
const LC_SEGMENT: u32 = 0x1;
const LC_SEGMENT_64: u32 = 0x19;
const VM_PROT_WRITE: u32 = 0x2;
const VM_PROT_EXECUTE: u32 = 0x4;

/// Flavor of Mach-O container.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum MachOKind {
    Mach32,
    Mach64,
    Fat,
}

/// One Mach-O segment load command.
#[derive(Debug, Clone, Serialize)]
pub struct MachOSegment {
    /// Segment name, for example `__TEXT`.
    pub name: String,
    /// Virtual address.
    pub virtual_address: u64,
    /// Virtual size.
    pub virtual_size: u64,
    /// Initial protection flags.
    pub init_protection: u32,
}

impl MachOSegment {
    /// Segment is mapped writable.
    #[must_use]
    pub const fn is_writable(&self) -> bool {
        self.init_protection & VM_PROT_WRITE != 0
    }

    /// Segment is mapped executable.
    #[must_use]
    pub const fn is_executable(&self) -> bool {
        self.init_protection & VM_PROT_EXECUTE != 0
    }
}

/// Parsed Mach-O metadata.
#[derive(Debug, Clone, Serialize)]
pub struct MachOInfo {
    /// Thin 32-bit, thin 64-bit, or universal binary.
    pub kind: MachOKind,
    /// CPU type, when this is a thin image.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cpu_type: Option<u32>,
    /// CPU subtype, when this is a thin image.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cpu_subtype: Option<u32>,
    /// Mach-O file type, when this is a thin image.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file_type: Option<u32>,
    /// Number of load commands.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub n_commands: Option<u32>,
    /// Total size of load commands.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub size_of_commands: Option<u32>,
    /// Architectures in a universal binary.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub architecture_count: Option<u32>,
    /// Segment load commands (thin images only).
    pub segments: Vec<MachOSegment>,
    /// Whether load command parsing hit a cap or a truncated table.
    pub load_commands_truncated: bool,
}

impl MachOInfo {
    /// Human-readable CPU architecture.
    #[must_use]
    pub fn cpu_name(&self) -> &'static str {
        match self.cpu_type.unwrap_or_default() {
            7 => "x86",
            0x0100_0007 => "x86-64",
            12 => "ARM",
            0x0100_000c => "ARM64",
            18 => "PowerPC",
            0x0100_0012 => "PowerPC64",
            _ => "unknown",
        }
    }

    /// Human-readable file type.
    #[must_use]
    pub fn file_type_name(&self) -> &'static str {
        match self.file_type.unwrap_or_default() {
            1 => "object",
            2 => "executable",
            6 => "dynamic library",
            8 => "bundle",
            10 => "debug symbols",
            _ => "unknown",
        }
    }
}

/// Parses a Mach-O header from a bounded prefix.
///
/// # Errors
///
/// Returns [`AnalysisError`] for short, non-Mach-O, or inconsistent headers.
pub fn parse(data: &[u8]) -> Result<MachOInfo, AnalysisError> {
    let magic = data.get(..4).ok_or(AnalysisError::TooShort)?;
    match magic {
        [0xca, 0xfe, 0xba, 0xbe] => parse_fat(data, false),
        [0xca, 0xfe, 0xba, 0xbf] => parse_fat(data, true),
        [0xbe, 0xba, 0xfe, 0xca] => parse_fat_le(data),
        [0xce, 0xfa, 0xed, 0xfe] => parse_thin(data, false, true),
        [0xfe, 0xed, 0xfa, 0xce] => parse_thin(data, false, false),
        [0xcf, 0xfa, 0xed, 0xfe] => parse_thin(data, true, true),
        [0xfe, 0xed, 0xfa, 0xcf] => parse_thin(data, true, false),
        _ => Err(AnalysisError::BadMagic),
    }
}

fn parse_fat(data: &[u8], fat64: bool) -> Result<MachOInfo, AnalysisError> {
    if data.len() < 8 {
        return Err(AnalysisError::TooShort);
    }
    let count = u32_be(data, 4).ok_or(AnalysisError::TooShort)?;
    if count > MAX_ARCHITECTURES {
        return Err(AnalysisError::Malformed("unreasonable architecture count"));
    }
    let entry_size: u64 = if fat64 { 32 } else { 20 };
    let expected = 8u64
        .checked_add(u64::from(count) * entry_size)
        .ok_or(AnalysisError::Malformed("fat header overflow"))?;
    if expected > data.len() as u64 {
        return Err(AnalysisError::Malformed("fat architecture table truncated"));
    }
    Ok(MachOInfo {
        kind: MachOKind::Fat,
        cpu_type: None,
        cpu_subtype: None,
        file_type: None,
        n_commands: None,
        size_of_commands: None,
        architecture_count: Some(count),
        segments: Vec::new(),
        load_commands_truncated: false,
    })
}

fn parse_fat_le(data: &[u8]) -> Result<MachOInfo, AnalysisError> {
    if data.len() < 8 {
        return Err(AnalysisError::TooShort);
    }
    let count = u32_le(data, 4).ok_or(AnalysisError::TooShort)?;
    if count > MAX_ARCHITECTURES {
        return Err(AnalysisError::Malformed("unreasonable architecture count"));
    }
    Ok(MachOInfo {
        kind: MachOKind::Fat,
        cpu_type: None,
        cpu_subtype: None,
        file_type: None,
        n_commands: None,
        size_of_commands: None,
        architecture_count: Some(count),
        segments: Vec::new(),
        load_commands_truncated: false,
    })
}

fn parse_thin(data: &[u8], is_64: bool, little_endian: bool) -> Result<MachOInfo, AnalysisError> {
    let minimum = if is_64 { 32 } else { 28 };
    if data.len() < minimum {
        return Err(AnalysisError::TooShort);
    }
    let read = |offset: usize| {
        if little_endian {
            u32_le(data, offset)
        } else {
            u32_be(data, offset)
        }
    };
    let cpu_type = read(4).ok_or(AnalysisError::TooShort)?;
    let cpu_subtype = read(8).ok_or(AnalysisError::TooShort)?;
    let file_type = read(12).ok_or(AnalysisError::TooShort)?;
    let n_commands = read(16).ok_or(AnalysisError::TooShort)?;
    let size_of_commands = read(20).ok_or(AnalysisError::TooShort)?;

    let (segments, load_commands_truncated) =
        parse_load_commands(data, is_64, little_endian, n_commands, size_of_commands);

    Ok(MachOInfo {
        kind: if is_64 {
            MachOKind::Mach64
        } else {
            MachOKind::Mach32
        },
        cpu_type: Some(cpu_type),
        cpu_subtype: Some(cpu_subtype),
        file_type: Some(file_type),
        n_commands: Some(n_commands),
        size_of_commands: Some(size_of_commands),
        architecture_count: None,
        segments,
        load_commands_truncated,
    })
}

fn parse_load_commands(
    data: &[u8],
    is_64: bool,
    little_endian: bool,
    n_commands: u32,
    size_of_commands: u32,
) -> (Vec<MachOSegment>, bool) {
    let header_size = if is_64 { 32usize } else { 28usize };
    let Some(region_end) = header_size.checked_add(size_of_commands as usize) else {
        return (Vec::new(), true);
    };
    if region_end > data.len() {
        return (Vec::new(), true);
    }

    let read32 = |offset: usize| {
        if little_endian {
            u32_le(data, offset)
        } else {
            u32_be(data, offset)
        }
    };
    let read64 = |offset: usize| {
        if little_endian {
            u64_le(data, offset)
        } else {
            u64_be(data, offset)
        }
    };

    let mut segments = Vec::new();
    let mut truncated = n_commands > MAX_PARSED_COMMANDS;
    let mut offset = header_size;

    for _ in 0..n_commands.min(MAX_PARSED_COMMANDS) {
        let Some(command) = read32(offset) else {
            truncated = true;
            break;
        };
        let Some(command_size) = read32(offset + 4) else {
            truncated = true;
            break;
        };
        if command_size < LOAD_COMMAND_MIN_SIZE {
            truncated = true;
            break;
        }
        let Some(end) = offset.checked_add(command_size as usize) else {
            truncated = true;
            break;
        };
        if end > region_end {
            truncated = true;
            break;
        }

        let segment = match command {
            LC_SEGMENT if !is_64 && command_size as usize >= 56 => {
                let name = segment_name(data, offset + 8);
                Some(MachOSegment {
                    name,
                    virtual_address: u64::from(read32(offset + 24).unwrap_or(0)),
                    virtual_size: u64::from(read32(offset + 28).unwrap_or(0)),
                    init_protection: read32(offset + 44).unwrap_or(0),
                })
            }
            LC_SEGMENT_64 if is_64 && command_size as usize >= 72 => {
                let name = segment_name(data, offset + 8);
                Some(MachOSegment {
                    name,
                    virtual_address: read64(offset + 24).unwrap_or(0),
                    virtual_size: read64(offset + 32).unwrap_or(0),
                    init_protection: read32(offset + 60).unwrap_or(0),
                })
            }
            _ => None,
        };

        if let Some(segment) = segment {
            if segments.len() < MAX_SEGMENTS {
                segments.push(segment);
            } else {
                truncated = true;
            }
        }
        offset = end;
    }

    (segments, truncated)
}

fn segment_name(data: &[u8], offset: usize) -> String {
    let bytes = data.get(offset..offset.saturating_add(16)).unwrap_or(&[]);
    let end = bytes
        .iter()
        .position(|&byte| byte == 0)
        .unwrap_or(bytes.len());
    bytes[..end]
        .iter()
        .map(|&byte| {
            if byte.is_ascii_graphic() {
                char::from(byte)
            } else {
                '?'
            }
        })
        .collect()
}

/// Builds indicators from parsed Mach-O metadata.
pub(crate) fn indicators(info: &MachOInfo) -> Vec<Indicator> {
    let mut indicators = Vec::new();
    if info.architecture_count == Some(0) {
        indicators.push(Indicator::new(
            IndicatorKind::MachOMalformed,
            "universal binary declares zero architectures",
        ));
    }
    if let Some(n_commands) = info.n_commands {
        if n_commands == 0 {
            indicators.push(Indicator::new(
                IndicatorKind::MachOMalformed,
                "Mach-O header declares no load commands",
            ));
        } else if n_commands > MAX_LOAD_COMMANDS {
            indicators.push(Indicator::new(
                IndicatorKind::MachOMalformed,
                format!("Mach-O header declares an unreasonable {n_commands} load commands"),
            ));
        }
    }
    if let (Some(n_commands), Some(size_of_commands)) = (info.n_commands, info.size_of_commands)
        && u64::from(size_of_commands) < u64::from(n_commands) * u64::from(LOAD_COMMAND_MIN_SIZE)
    {
        indicators.push(Indicator::new(
            IndicatorKind::MachOMalformed,
            "load command table is too small for the declared commands",
        ));
    }
    for segment in &info.segments {
        if segment.is_writable() && segment.is_executable() {
            indicators.push(Indicator::new(
                IndicatorKind::MachOWritableExecutableSegment,
                format!("segment '{}' is both writable and executable", segment.name),
            ));
        }
    }
    indicators
}

#[cfg(test)]
mod tests {
    use super::{MachOKind, indicators, parse};
    use crate::error::AnalysisError;
    use crate::indicator::IndicatorKind;

    #[test]
    fn parses_thin_64_bit_header() {
        let data = crate::fixtures::macho64(2, 16);
        let info = parse(&data).unwrap();
        assert_eq!(info.kind, MachOKind::Mach64);
        assert_eq!(info.cpu_name(), "ARM64");
        assert_eq!(info.file_type_name(), "executable");
        assert_eq!(info.n_commands, Some(2));
        assert!(indicators(&info).is_empty());
    }

    #[test]
    fn parses_fat_header() {
        let data = crate::fixtures::macho_fat(2);
        let info = parse(&data).unwrap();
        assert_eq!(info.kind, MachOKind::Fat);
        assert_eq!(info.architecture_count, Some(2));
    }

    #[test]
    fn flags_missing_load_commands() {
        let data = crate::fixtures::macho64(0, 0);
        let info = parse(&data).unwrap();
        let kinds: Vec<IndicatorKind> = indicators(&info).iter().map(|i| i.kind).collect();
        assert!(kinds.contains(&IndicatorKind::MachOMalformed));
    }

    #[test]
    fn rejects_truncated_header() {
        assert_eq!(parse(&[0xcf, 0xfa]).unwrap_err(), AnalysisError::TooShort);
        assert_eq!(parse(b"nope").unwrap_err(), AnalysisError::BadMagic);
    }

    #[test]
    fn parses_segments_and_flags_wx() {
        let info = parse(&crate::fixtures::macho64_with_segment(6)).unwrap();
        assert_eq!(info.segments.len(), 1);
        assert_eq!(info.segments[0].name, "__TEXT");
        assert!(info.segments[0].is_writable());
        assert!(info.segments[0].is_executable());
        assert!(!info.load_commands_truncated);

        let kinds: Vec<IndicatorKind> = indicators(&info).iter().map(|i| i.kind).collect();
        assert!(kinds.contains(&IndicatorKind::MachOWritableExecutableSegment));
    }

    #[test]
    fn read_execute_segment_is_not_flagged() {
        let info = parse(&crate::fixtures::macho64_with_segment(5)).unwrap();
        assert!(
            !indicators(&info)
                .iter()
                .any(|i| i.kind == IndicatorKind::MachOWritableExecutableSegment)
        );
    }

    #[test]
    fn truncated_load_commands_are_marked() {
        let mut data = crate::fixtures::macho64_with_segment(6);
        data.truncate(40);
        let info = parse(&data).unwrap();
        assert!(info.load_commands_truncated);
        assert!(info.segments.is_empty());
    }
}
