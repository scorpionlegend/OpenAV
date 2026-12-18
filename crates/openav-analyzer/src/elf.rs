//! Bounds-checked ELF header and program header inspection.

use serde::Serialize;

use crate::bytes::{u16_be, u16_le, u32_be, u32_le, u64_be, u64_le};
use crate::error::AnalysisError;
use crate::indicator::{Indicator, IndicatorKind};

const ELF_HEADER_32: usize = 52;
const ELF_HEADER_64: usize = 64;
const PROGRAM_HEADER_32: usize = 32;
const PROGRAM_HEADER_64: usize = 56;
const MAX_PROGRAM_HEADERS: u16 = 128;

const PT_LOAD: u32 = 1;
const PT_GNU_STACK: u32 = 0x6474_e551;
const PF_X: u32 = 1;
const PF_W: u32 = 2;

/// ELF word size.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum ElfClass {
    Elf32,
    Elf64,
}

/// ELF byte order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum ElfEndian {
    Little,
    Big,
}

/// Parsed ELF metadata.
#[derive(Debug, Clone, Serialize)]
pub struct ElfInfo {
    /// 32- or 64-bit ELF.
    pub class: ElfClass,
    /// File byte order.
    pub endianness: ElfEndian,
    /// OS ABI byte from the identification block.
    pub os_abi: u8,
    /// Object file type (`ET_*`).
    pub file_type: u16,
    /// Target machine (`EM_*`).
    pub machine: u16,
    /// Entry point virtual address.
    pub entry_point: u64,
    /// Number of program headers declared.
    pub program_header_count: u16,
    /// Number of section headers declared.
    pub section_header_count: u16,
    /// Loadable segments that are both writable and executable.
    pub writable_executable_segments: u32,
    /// Whether the GNU stack segment is executable, when present.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub executable_stack: Option<bool>,
}

impl ElfInfo {
    /// Human-readable architecture.
    #[must_use]
    pub const fn machine_name(&self) -> &'static str {
        match self.machine {
            0x03 => "x86",
            0x3e => "x86-64",
            0x28 => "ARM",
            0xb7 => "ARM64",
            0x08 => "MIPS",
            0x14 => "PowerPC",
            0x15 => "PowerPC64",
            0xf3 => "RISC-V",
            0x16 => "S390",
            _ => "unknown",
        }
    }

    /// Human-readable object type.
    #[must_use]
    pub const fn file_type_name(&self) -> &'static str {
        match self.file_type {
            1 => "relocatable object",
            2 => "executable",
            3 => "shared object / PIE",
            4 => "core dump",
            _ => "unknown",
        }
    }

    /// Returns `true` for 64-bit ELF.
    #[must_use]
    pub const fn is_64_bit(&self) -> bool {
        matches!(self.class, ElfClass::Elf64)
    }
}

/// Parses an ELF header and its program header table when present.
///
/// # Errors
///
/// Returns [`AnalysisError`] for a short, non-ELF, or unsupported header.
pub fn parse(data: &[u8]) -> Result<ElfInfo, AnalysisError> {
    if data.len() < 16 {
        return Err(AnalysisError::TooShort);
    }
    if &data[..4] != b"\x7fELF" {
        return Err(AnalysisError::BadMagic);
    }
    let class = match data[4] {
        1 => ElfClass::Elf32,
        2 => ElfClass::Elf64,
        _ => return Err(AnalysisError::Unsupported("unknown ELF class")),
    };
    let endianness = match data[5] {
        1 => ElfEndian::Little,
        2 => ElfEndian::Big,
        _ => return Err(AnalysisError::Unsupported("unknown ELF byte order")),
    };
    let os_abi = data[7];

    let minimum = match class {
        ElfClass::Elf32 => ELF_HEADER_32,
        ElfClass::Elf64 => ELF_HEADER_64,
    };
    if data.len() < minimum {
        return Err(AnalysisError::TooShort);
    }

    let read16 = |offset: usize| match endianness {
        ElfEndian::Little => u16_le(data, offset),
        ElfEndian::Big => u16_be(data, offset),
    };
    let read32 = |offset: usize| match endianness {
        ElfEndian::Little => u32_le(data, offset),
        ElfEndian::Big => u32_be(data, offset),
    };
    let read64 = |offset: usize| match endianness {
        ElfEndian::Little => u64_le(data, offset),
        ElfEndian::Big => u64_be(data, offset),
    };

    let file_type = read16(16).ok_or(AnalysisError::TooShort)?;
    let machine = read16(18).ok_or(AnalysisError::TooShort)?;

    let (
        entry_point,
        program_offset,
        program_entry_size,
        program_header_count,
        section_header_count,
    ) = match class {
        ElfClass::Elf64 => (
            read64(24).ok_or(AnalysisError::TooShort)?,
            read64(32).ok_or(AnalysisError::TooShort)?,
            read16(54).ok_or(AnalysisError::TooShort)?,
            read16(56).ok_or(AnalysisError::TooShort)?,
            read16(60).ok_or(AnalysisError::TooShort)?,
        ),
        ElfClass::Elf32 => (
            u64::from(read32(24).ok_or(AnalysisError::TooShort)?),
            u64::from(read32(28).ok_or(AnalysisError::TooShort)?),
            read16(42).ok_or(AnalysisError::TooShort)?,
            read16(44).ok_or(AnalysisError::TooShort)?,
            read16(48).ok_or(AnalysisError::TooShort)?,
        ),
    };

    let mut writable_executable_segments = 0u32;
    let mut executable_stack = None;

    if program_header_count > 0 {
        let expected_size = match class {
            ElfClass::Elf32 => PROGRAM_HEADER_32,
            ElfClass::Elf64 => PROGRAM_HEADER_64,
        };
        if (program_entry_size as usize) >= expected_size {
            let count = program_header_count.min(MAX_PROGRAM_HEADERS) as usize;
            if let Ok(base_offset) = usize::try_from(program_offset) {
                for index in 0..count {
                    let Some(base) = base_offset.checked_add(index * program_entry_size as usize)
                    else {
                        break;
                    };
                    if base
                        .checked_add(expected_size)
                        .is_none_or(|end| end > data.len())
                    {
                        break;
                    }
                    let (segment_type, flags) = match class {
                        ElfClass::Elf64 => (
                            read32(base).unwrap_or_default(),
                            read32(base + 4).unwrap_or_default(),
                        ),
                        ElfClass::Elf32 => (
                            read32(base).unwrap_or_default(),
                            read32(base + 24).unwrap_or_default(),
                        ),
                    };
                    if segment_type == PT_LOAD && flags & PF_W != 0 && flags & PF_X != 0 {
                        writable_executable_segments += 1;
                    }
                    if segment_type == PT_GNU_STACK {
                        executable_stack = Some(flags & PF_X != 0);
                    }
                }
            }
        }
    }

    Ok(ElfInfo {
        class,
        endianness,
        os_abi,
        file_type,
        machine,
        entry_point,
        program_header_count,
        section_header_count,
        writable_executable_segments,
        executable_stack,
    })
}

/// Builds indicators from parsed ELF metadata.
pub(crate) fn indicators(info: &ElfInfo) -> Vec<Indicator> {
    let mut indicators = Vec::new();
    if info.writable_executable_segments > 0 {
        indicators.push(Indicator::new(
            IndicatorKind::ElfWritableExecutableSegment,
            format!(
                "{} loadable segment(s) are both writable and executable",
                info.writable_executable_segments
            ),
        ));
    }
    if info.executable_stack == Some(true) {
        indicators.push(Indicator::new(
            IndicatorKind::ElfExecutableStack,
            "the GNU stack segment is marked executable",
        ));
    }
    indicators
}

#[cfg(test)]
mod tests {
    use super::{ElfClass, ElfEndian, indicators, parse};
    use crate::error::AnalysisError;
    use crate::indicator::IndicatorKind;

    #[test]
    fn parses_elf64_fixture() {
        let data = crate::fixtures::elf64_with_wx_segments();
        let info = parse(&data).unwrap();
        assert_eq!(info.class, ElfClass::Elf64);
        assert_eq!(info.endianness, ElfEndian::Little);
        assert_eq!(info.machine_name(), "x86-64");
        assert_eq!(info.file_type_name(), "executable");
        assert_eq!(info.entry_point, 0x401000);
        assert_eq!(info.program_header_count, 2);
        assert_eq!(info.writable_executable_segments, 1);
        assert_eq!(info.executable_stack, Some(true));
    }

    #[test]
    fn rejects_short_and_bad_headers() {
        assert_eq!(parse(&[0x7f, b'E']).unwrap_err(), AnalysisError::TooShort);
        assert_eq!(
            parse(b"not an elf file at all").unwrap_err(),
            AnalysisError::BadMagic
        );
    }

    #[test]
    fn rejects_unknown_class() {
        let mut data = crate::fixtures::elf64_with_wx_segments();
        data[4] = 9;
        assert!(matches!(parse(&data), Err(AnalysisError::Unsupported(_))));
    }

    #[test]
    fn emits_segment_indicators() {
        let info = parse(&crate::fixtures::elf64_with_wx_segments()).unwrap();
        let kinds: Vec<IndicatorKind> = indicators(&info).iter().map(|i| i.kind).collect();
        assert!(kinds.contains(&IndicatorKind::ElfWritableExecutableSegment));
        assert!(kinds.contains(&IndicatorKind::ElfExecutableStack));
    }
}
