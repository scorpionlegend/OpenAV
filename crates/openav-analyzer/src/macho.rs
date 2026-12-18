//! Bounds-checked Mach-O (thin and universal) header inspection.

use serde::Serialize;

use crate::bytes::{u32_be, u32_le};
use crate::error::AnalysisError;
use crate::indicator::{Indicator, IndicatorKind};

const MAX_ARCHITECTURES: u32 = 32;
const MAX_LOAD_COMMANDS: u32 = 10_000;
const LOAD_COMMAND_MIN_SIZE: u32 = 8;

/// Flavor of Mach-O container.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum MachOKind {
    Mach32,
    Mach64,
    Fat,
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
    })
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
    if let (Some(n_commands), Some(size_of_commands)) = (info.n_commands, info.size_of_commands) {
        if u64::from(size_of_commands) < u64::from(n_commands) * u64::from(LOAD_COMMAND_MIN_SIZE) {
            indicators.push(Indicator::new(
                IndicatorKind::MachOMalformed,
                "load command table is too small for the declared commands",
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
}
