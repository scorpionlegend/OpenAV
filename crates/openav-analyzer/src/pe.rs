//! Bounds-checked Windows Portable Executable (PE) header inspection.
//!
//! Only the headers and section table are parsed. Sections are never loaded
//! or executed; raw data is read solely to compute entropy when it falls
//! inside the analyzed prefix.

use serde::Serialize;

use crate::bytes::{u16_le, u32_le, u64_le};
use crate::entropy::shannon;
use crate::error::AnalysisError;
use crate::indicator::{Indicator, IndicatorKind};

const DOS_HEADER_SIZE: usize = 0x40;
const COFF_HEADER_SIZE: usize = 20;
const SECTION_HEADER_SIZE: usize = 40;
const MAX_SECTIONS: u16 = 96;
const OPTIONAL_MAGIC_PE32: u16 = 0x10b;
const OPTIONAL_MAGIC_PE32_PLUS: u16 = 0x20b;
const MIN_OPTIONAL_HEADER_SIZE: usize = 70;
const HIGH_ENTROPY_THRESHOLD: f64 = 7.2;
const MIN_ENTROPY_SECTION_SIZE: u32 = 4096;
const MAX_IMPORT_LIBRARIES: usize = 64;
const MAX_IMPORTS_PER_LIBRARY: usize = 512;
const MAX_IMPORT_NAME: usize = 128;
const IMPORT_DESCRIPTOR_SIZE: usize = 20;

/// APIs frequently abused by malware. Common-but-benign APIs such as
/// `LoadLibrary` are deliberately excluded to keep the signal meaningful.
const SUSPICIOUS_IMPORT_APIS: &[&str] = &[
    "virtualallocex",
    "virtualprotect",
    "writeprocessmemory",
    "createremotethread",
    "queueuserapc",
    "setwindowshookexa",
    "setwindowshookexw",
    "getasynckeystate",
    "urldownloadtofilea",
    "urldownloadtofilew",
    "winexec",
    "shellexecutea",
    "shellexecutew",
    "internetopenurla",
    "internetopenurlw",
    "internetreadfile",
    "ntunmapviewofsection",
    "rtlmovememory",
];

/// One imported library and its function names.
#[derive(Debug, Clone, Serialize)]
pub struct PeImportLibrary {
    /// DLL name.
    pub name: String,
    /// Imported functions, by name or `#ordinal`.
    pub functions: Vec<String>,
}

/// One PE section header plus derived facts.
#[derive(Debug, Clone, Serialize)]
pub struct PeSection {
    /// Section name with trailing NUL bytes removed.
    pub name: String,
    /// Size in memory when loaded.
    pub virtual_size: u32,
    /// Relative virtual address.
    pub virtual_address: u32,
    /// Size on disk.
    pub raw_size: u32,
    /// File offset of the raw data.
    pub raw_pointer: u32,
    /// Section characteristic flags.
    pub characteristics: u32,
    /// Shannon entropy of the raw data, when it lies inside the analyzed
    /// prefix and is large enough to be meaningful.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub entropy: Option<f64>,
}

impl PeSection {
    /// Section can be executed.
    #[must_use]
    pub const fn is_executable(&self) -> bool {
        self.characteristics & 0x2000_0000 != 0
    }

    /// Section can be written to.
    #[must_use]
    pub const fn is_writable(&self) -> bool {
        self.characteristics & 0x8000_0000 != 0
    }

    /// Section can be read.
    #[must_use]
    pub const fn is_readable(&self) -> bool {
        self.characteristics & 0x4000_0000 != 0
    }

    /// Human-readable permission list.
    #[must_use]
    pub fn permissions(&self) -> String {
        let mut parts = Vec::new();
        if self.is_readable() {
            parts.push("read");
        }
        if self.is_writable() {
            parts.push("write");
        }
        if self.is_executable() {
            parts.push("execute");
        }
        if parts.is_empty() {
            return "none".to_string();
        }
        parts.join(" ")
    }
}

/// Parsed PE metadata.
#[derive(Debug, Clone, Serialize)]
pub struct PeInfo {
    /// COFF machine type.
    pub machine: u16,
    /// Number of section headers.
    pub number_of_sections: u16,
    /// COFF timestamp.
    pub timestamp: u32,
    /// COFF characteristics.
    pub characteristics: u16,
    /// Optional header magic (PE32 or PE32+).
    pub optional_magic: u16,
    /// Entry point relative virtual address.
    pub entry_point: u32,
    /// Preferred load address.
    pub image_base: u64,
    /// Subsystem required to run the image.
    pub subsystem: u16,
    /// Section headers in table order.
    pub sections: Vec<PeSection>,
    /// Imported libraries and function names, bounded by parser limits.
    pub imports: Vec<PeImportLibrary>,
    /// Whether import parsing hit a cap or an unreadable region.
    pub imports_truncated: bool,
}

impl PeInfo {
    /// Human-readable machine architecture.
    #[must_use]
    pub const fn machine_name(&self) -> &'static str {
        match self.machine {
            0x014c => "x86",
            0x8664 => "x86-64",
            0x01c0 | 0x01c4 => "ARM",
            0xaa64 => "ARM64",
            0x0200 => "IA-64",
            0x5032 => "RISC-V 32",
            0x5064 => "RISC-V 64",
            _ => "unknown",
        }
    }

    /// Human-readable subsystem.
    #[must_use]
    pub const fn subsystem_name(&self) -> &'static str {
        match self.subsystem {
            1 => "native",
            2 => "Windows GUI",
            3 => "Windows console",
            9 => "Windows CE",
            10 => "EFI application",
            13 => "EFI boot service driver",
            14 => "Xbox",
            16 => "Windows boot application",
            _ => "unknown",
        }
    }

    /// Returns `true` when the file is a dynamic library.
    #[must_use]
    pub const fn is_dll(&self) -> bool {
        self.characteristics & 0x2000 != 0
    }

    /// Returns `true` when the image is marked executable.
    #[must_use]
    pub const fn is_executable_image(&self) -> bool {
        self.characteristics & 0x0002 != 0
    }

    /// Returns `true` for 64-bit PE32+ images.
    #[must_use]
    pub const fn is_pe32_plus(&self) -> bool {
        self.optional_magic == OPTIONAL_MAGIC_PE32_PLUS
    }

    /// Number of parsed sections.
    #[must_use]
    pub fn section_count(&self) -> usize {
        self.sections.len()
    }
}

/// Parses PE headers from a bounded prefix.
///
/// # Errors
///
/// Returns [`AnalysisError`] when the DOS/PE magic is wrong or any structure
/// lies outside the provided bytes.
pub fn parse(data: &[u8]) -> Result<PeInfo, AnalysisError> {
    if data.len() < DOS_HEADER_SIZE {
        return Err(AnalysisError::TooShort);
    }
    if &data[..2] != b"MZ" {
        return Err(AnalysisError::BadMagic);
    }

    let pe_offset = u32_le(data, 0x3c).ok_or(AnalysisError::TooShort)? as usize;
    let signature_end = pe_offset
        .checked_add(4)
        .ok_or(AnalysisError::Malformed("PE offset overflow"))?;
    if data.get(pe_offset..signature_end) != Some(b"PE\0\0") {
        return Err(AnalysisError::BadMagic);
    }

    let coff = signature_end;
    let optional_start = coff
        .checked_add(COFF_HEADER_SIZE)
        .ok_or(AnalysisError::Malformed("PE header offset overflow"))?;

    let machine = u16_le(data, coff).ok_or(AnalysisError::TooShort)?;
    let number_of_sections = u16_le(data, coff + 2).ok_or(AnalysisError::TooShort)?;
    let timestamp = u32_le(data, coff + 4).ok_or(AnalysisError::TooShort)?;
    let characteristics = u16_le(data, coff + 18).ok_or(AnalysisError::TooShort)?;
    let optional_size = u16_le(data, coff + 16).ok_or(AnalysisError::TooShort)? as usize;

    if number_of_sections > MAX_SECTIONS {
        return Err(AnalysisError::Malformed("unreasonable section count"));
    }
    if optional_size < MIN_OPTIONAL_HEADER_SIZE {
        return Err(AnalysisError::Malformed("optional header is too small"));
    }
    let optional_end = optional_start
        .checked_add(optional_size)
        .ok_or(AnalysisError::Malformed("optional header overflow"))?;
    if optional_end > data.len() {
        return Err(AnalysisError::Malformed(
            "optional header outside analyzed data",
        ));
    }

    let optional_magic = u16_le(data, optional_start).ok_or(AnalysisError::TooShort)?;
    if optional_magic != OPTIONAL_MAGIC_PE32 && optional_magic != OPTIONAL_MAGIC_PE32_PLUS {
        return Err(AnalysisError::Unsupported("unknown optional header magic"));
    }
    let entry_point = u32_le(data, optional_start + 16).ok_or(AnalysisError::TooShort)?;
    let image_base = if optional_magic == OPTIONAL_MAGIC_PE32_PLUS {
        u64_le(data, optional_start + 24).ok_or(AnalysisError::TooShort)?
    } else {
        u64::from(u32_le(data, optional_start + 28).ok_or(AnalysisError::TooShort)?)
    };
    let subsystem = u16_le(data, optional_start + 68).ok_or(AnalysisError::TooShort)?;

    let section_table_start = optional_end;
    let section_table_end = section_table_start
        .checked_add(number_of_sections as usize * SECTION_HEADER_SIZE)
        .ok_or(AnalysisError::Malformed("section table overflow"))?;
    if section_table_end > data.len() {
        return Err(AnalysisError::Malformed(
            "section table outside analyzed data",
        ));
    }

    let mut sections = Vec::with_capacity(number_of_sections as usize);
    for index in 0..number_of_sections as usize {
        let base = section_table_start + index * SECTION_HEADER_SIZE;
        let name_bytes = &data[base..base + 8];
        let name_end = name_bytes
            .iter()
            .position(|&byte| byte == 0)
            .unwrap_or(name_bytes.len());
        let name = name_bytes[..name_end]
            .iter()
            .map(|&byte| {
                if byte.is_ascii_graphic() || byte == b' ' {
                    char::from(byte)
                } else {
                    '.'
                }
            })
            .collect::<String>();

        let virtual_size = u32_le(data, base + 8).ok_or(AnalysisError::TooShort)?;
        let virtual_address = u32_le(data, base + 12).ok_or(AnalysisError::TooShort)?;
        let raw_size = u32_le(data, base + 16).ok_or(AnalysisError::TooShort)?;
        let raw_pointer = u32_le(data, base + 20).ok_or(AnalysisError::TooShort)?;
        let section_characteristics = u32_le(data, base + 36).ok_or(AnalysisError::TooShort)?;

        let entropy = section_entropy(data, raw_pointer, raw_size);

        sections.push(PeSection {
            name,
            virtual_size,
            virtual_address,
            raw_size,
            raw_pointer,
            characteristics: section_characteristics,
            entropy,
        });
    }

    let (imports, imports_truncated) = parse_imports(
        data,
        &sections,
        optional_start,
        optional_magic == OPTIONAL_MAGIC_PE32_PLUS,
    );

    Ok(PeInfo {
        machine,
        number_of_sections,
        timestamp,
        characteristics,
        optional_magic,
        entry_point,
        image_base,
        subsystem,
        sections,
        imports,
        imports_truncated,
    })
}

fn section_entropy(data: &[u8], raw_pointer: u32, raw_size: u32) -> Option<f64> {
    if raw_size < MIN_ENTROPY_SECTION_SIZE {
        return None;
    }
    let start = raw_pointer as usize;
    let end = start.checked_add(raw_size as usize)?;
    data.get(start..end).map(shannon)
}

/// Maps a relative virtual address to a file offset using the section table.
fn rva_to_offset(sections: &[PeSection], rva: u32) -> Option<usize> {
    for section in sections {
        let span = section.virtual_size.max(section.raw_size);
        if rva >= section.virtual_address
            && u64::from(rva) < u64::from(section.virtual_address) + u64::from(span)
        {
            let delta = rva - section.virtual_address;
            if delta >= section.raw_size {
                return None;
            }
            return (section.raw_pointer as usize).checked_add(delta as usize);
        }
    }
    None
}

fn read_c_string_at_rva(
    data: &[u8],
    sections: &[PeSection],
    rva: u32,
    max_length: usize,
) -> Option<String> {
    let offset = rva_to_offset(sections, rva)?;
    let bytes = data.get(offset..)?;
    let end = bytes
        .iter()
        .position(|&byte| byte == 0)
        .unwrap_or(bytes.len())
        .min(max_length);
    if end == 0 {
        return Some(String::new());
    }
    let text = &bytes[..end];
    if !text
        .iter()
        .all(|byte| byte.is_ascii_graphic() || *byte == b' ')
    {
        return None;
    }
    Some(String::from_utf8_lossy(text).into_owned())
}

fn parse_imports(
    data: &[u8],
    sections: &[PeSection],
    optional_start: usize,
    pe32_plus: bool,
) -> (Vec<PeImportLibrary>, bool) {
    let directory_base = optional_start + if pe32_plus { 112 } else { 96 };
    let count_offset = optional_start + if pe32_plus { 108 } else { 92 };
    let Some(directory_count) = u32_le(data, count_offset) else {
        return (Vec::new(), false);
    };
    if directory_count < 2 {
        return (Vec::new(), false);
    }
    let Some(import_rva) = u32_le(data, directory_base + 8) else {
        return (Vec::new(), false);
    };
    if import_rva == 0 {
        return (Vec::new(), false);
    }
    let Some(import_offset) = rva_to_offset(sections, import_rva) else {
        return (Vec::new(), true);
    };

    let thunk_size = if pe32_plus { 8 } else { 4 };
    let ordinal_flag = if pe32_plus { 1u64 << 63 } else { 1u64 << 31 };
    let mut libraries = Vec::new();
    let mut truncated = false;

    for index in 0..MAX_IMPORT_LIBRARIES {
        let Some(descriptor) = import_offset.checked_add(index * IMPORT_DESCRIPTOR_SIZE) else {
            truncated = true;
            break;
        };
        let Some(name_rva) = u32_le(data, descriptor + 12) else {
            truncated = true;
            break;
        };
        let Some(first_thunk) = u32_le(data, descriptor + 16) else {
            truncated = true;
            break;
        };
        let original_thunk = u32_le(data, descriptor).unwrap_or(0);
        if name_rva == 0 && first_thunk == 0 && original_thunk == 0 {
            break;
        }

        let library_name = read_c_string_at_rva(data, sections, name_rva, MAX_IMPORT_NAME)
            .unwrap_or_else(|| "<invalid>".to_string());
        let thunk_rva = if original_thunk != 0 {
            original_thunk
        } else {
            first_thunk
        };

        let mut functions = Vec::new();
        if let Some(thunk_offset) = rva_to_offset(sections, thunk_rva) {
            for thunk_index in 0..MAX_IMPORTS_PER_LIBRARY {
                let Some(offset) = thunk_offset.checked_add(thunk_index * thunk_size) else {
                    truncated = true;
                    break;
                };
                let value = if pe32_plus {
                    u64_le(data, offset)
                } else {
                    u32_le(data, offset).map(u64::from)
                };
                let Some(value) = value else {
                    truncated = true;
                    break;
                };
                if value == 0 {
                    break;
                }
                if value & ordinal_flag != 0 {
                    functions.push(format!("#{}", value & 0xffff));
                    continue;
                }
                let Ok(hint_name_rva) = u32::try_from(value) else {
                    truncated = true;
                    continue;
                };
                match read_c_string_at_rva(
                    data,
                    sections,
                    hint_name_rva.saturating_add(2),
                    MAX_IMPORT_NAME,
                ) {
                    Some(name) => functions.push(name),
                    None => truncated = true,
                }
            }
        } else {
            truncated = true;
        }

        libraries.push(PeImportLibrary {
            name: library_name,
            functions,
        });
    }

    if libraries.len() >= MAX_IMPORT_LIBRARIES {
        truncated = true;
    }
    (libraries, truncated)
}

/// Builds indicators from parsed PE metadata.
pub(crate) fn indicators(info: &PeInfo) -> Vec<Indicator> {
    let mut indicators = Vec::new();

    for section in &info.sections {
        if section.is_executable() && section.is_writable() {
            indicators.push(Indicator::new(
                IndicatorKind::PeWritableExecutableSection,
                format!("section '{}' is both writable and executable", section.name),
            ));
        }
        if is_packed_name(&section.name) {
            indicators.push(Indicator::new(
                IndicatorKind::PePackedSectionName,
                format!(
                    "section name '{}' matches a known packer or protector",
                    section.name
                ),
            ));
        }
        if let Some(entropy) = section.entropy
            && entropy >= HIGH_ENTROPY_THRESHOLD
        {
            indicators.push(Indicator::new(
                IndicatorKind::PeHighEntropySection,
                format!(
                    "section '{}' has entropy {entropy:.2} over {} bytes (possible packing or encryption)",
                    section.name, section.raw_size
                ),
            ));
        }
    }

    if info.entry_point != 0 && !info.sections.is_empty() {
        let entry = info.entry_point;
        let inside = info.sections.iter().any(|section| {
            let start = section.virtual_address;
            let span = section.virtual_size.max(section.raw_size);
            entry >= start && u64::from(entry) < u64::from(start) + u64::from(span)
        });
        if !inside {
            indicators.push(Indicator::new(
                IndicatorKind::PeEntryPointOutsideSections,
                format!("entry point 0x{entry:x} is outside every section"),
            ));
        }
    }

    let mut suspicious_imports: Vec<String> = Vec::new();
    for library in &info.imports {
        for function in &library.functions {
            let lower = function.to_ascii_lowercase();
            if SUSPICIOUS_IMPORT_APIS.contains(&lower.as_str())
                && !suspicious_imports.contains(function)
            {
                suspicious_imports.push(function.clone());
            }
        }
    }
    if !suspicious_imports.is_empty() {
        let shown = suspicious_imports
            .iter()
            .take(5)
            .cloned()
            .collect::<Vec<_>>()
            .join(", ");
        indicators.push(Indicator::new(
            IndicatorKind::PeSuspiciousImportApi,
            format!("imports APIs commonly abused by malware: {shown}"),
        ));
    }

    indicators
}

fn is_packed_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.starts_with(".upx")
        || lower.starts_with("upx")
        || lower.starts_with(".vmp")
        || lower.starts_with(".mpress")
        || matches!(
            lower.as_str(),
            ".aspack"
                | ".adata"
                | ".themida"
                | ".packed"
                | ".petite"
                | ".nsp"
                | ".taz"
                | ".enigma1"
                | ".enigma2"
        )
}

#[cfg(test)]
mod tests {
    use super::{indicators, parse};
    use crate::error::AnalysisError;
    use crate::indicator::IndicatorKind;

    #[test]
    fn parses_minimal_pe() {
        let data = crate::fixtures::pe_executable();
        let info = parse(&data).unwrap();
        assert_eq!(info.machine, 0x8664);
        assert_eq!(info.machine_name(), "x86-64");
        assert_eq!(info.subsystem_name(), "Windows console");
        assert!(info.is_pe32_plus());
        assert!(info.is_executable_image());
        assert!(!info.is_dll());
        assert_eq!(info.section_count(), 3);
        assert_eq!(info.sections[0].name, ".text");
        assert!(info.sections[0].is_executable());
        assert!(!info.sections[0].is_writable());
    }

    #[test]
    fn rejects_bad_magic() {
        assert_eq!(
            parse(b"not a pe file").unwrap_err(),
            AnalysisError::TooShort
        );
        let mut data = crate::fixtures::pe_executable();
        data[0] = b'X';
        assert_eq!(parse(&data).unwrap_err(), AnalysisError::BadMagic);
    }

    #[test]
    fn rejects_out_of_bounds_pe_offset() {
        let mut data = crate::fixtures::pe_executable();
        data[0x3c..0x40].copy_from_slice(&0xffff_fff0u32.to_le_bytes());
        assert_eq!(parse(&data).unwrap_err(), AnalysisError::BadMagic);
    }

    #[test]
    fn rejects_truncated_section_table() {
        let data = crate::fixtures::pe_executable();
        let truncated = &data[..0x150];
        assert!(matches!(parse(truncated), Err(AnalysisError::Malformed(_))));
    }

    #[test]
    fn reports_structural_indicators() {
        let data = crate::fixtures::pe_executable();
        let info = parse(&data).unwrap();
        let kinds: Vec<IndicatorKind> = indicators(&info).iter().map(|i| i.kind).collect();
        assert!(kinds.contains(&IndicatorKind::PeWritableExecutableSection));
        assert!(kinds.contains(&IndicatorKind::PeHighEntropySection));
    }

    #[test]
    fn parses_imports_and_flags_suspicious_apis() {
        let data = crate::fixtures::pe_with_suspicious_import();
        let info = parse(&data).unwrap();
        assert_eq!(info.imports.len(), 1);
        assert_eq!(info.imports[0].name, "KERNEL32.dll");
        assert!(
            info.imports[0]
                .functions
                .iter()
                .any(|function| function == "VirtualAllocEx")
        );
        assert!(!info.imports_truncated);

        let kinds: Vec<IndicatorKind> = indicators(&info).iter().map(|i| i.kind).collect();
        assert!(kinds.contains(&IndicatorKind::PeSuspiciousImportApi));
    }

    #[test]
    fn unreadable_import_directory_is_marked_truncated() {
        let mut data = crate::fixtures::pe_with_suspicious_import();
        let optional = 0x40 + 24;
        let import_entry = optional + 112 + 8;
        data[import_entry..import_entry + 4].copy_from_slice(&0x9000u32.to_le_bytes());

        let info = parse(&data).unwrap();
        assert!(info.imports_truncated);
        assert!(info.imports.is_empty());
    }
}
