//! File format identification from magic bytes.

use std::fmt;

use serde::Serialize;

/// Known archive containers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum ArchiveKind {
    #[serde(rename = "zip")]
    Zip,
    #[serde(rename = "gzip")]
    Gzip,
    #[serde(rename = "bzip2")]
    Bzip2,
    #[serde(rename = "xz")]
    Xz,
    #[serde(rename = "7z")]
    SevenZip,
    #[serde(rename = "rar")]
    Rar,
    #[serde(rename = "tar")]
    Tar,
}

impl ArchiveKind {
    /// Short uppercase name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Zip => "ZIP",
            Self::Gzip => "GZIP",
            Self::Bzip2 => "BZIP2",
            Self::Xz => "XZ",
            Self::SevenZip => "7Z",
            Self::Rar => "RAR",
            Self::Tar => "TAR",
        }
    }
}

impl fmt::Display for ArchiveKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Container format identified from the first bytes of a file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum FileFormat {
    /// Windows Portable Executable.
    Pe,
    /// DOS `MZ` executable without a PE header.
    DosExecutable,
    /// ELF executable or object.
    Elf,
    /// Thin Mach-O image.
    MachO,
    /// Universal (fat) Mach-O binary.
    MachOFat,
    /// Java class file.
    JavaClass,
    /// WebAssembly module.
    Wasm,
    /// PDF document.
    Pdf,
    /// Archive container.
    Archive(ArchiveKind),
    /// OLE compound document (MSI, legacy Office).
    OleCompound,
    /// Textual content.
    Text,
    /// Unrecognized binary.
    Unknown,
}

impl FileFormat {
    /// Returns `true` for native executable formats.
    #[must_use]
    pub const fn is_executable(self) -> bool {
        matches!(
            self,
            Self::Pe | Self::DosExecutable | Self::Elf | Self::MachO | Self::MachOFat
        )
    }

    /// Returns `true` for textual content.
    #[must_use]
    pub const fn is_text(self) -> bool {
        matches!(self, Self::Text)
    }
}

impl fmt::Display for FileFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Pe => f.write_str("Portable Executable (PE)"),
            Self::DosExecutable => f.write_str("DOS executable (MZ)"),
            Self::Elf => f.write_str("ELF executable"),
            Self::MachO => f.write_str("Mach-O executable"),
            Self::MachOFat => f.write_str("Mach-O universal binary"),
            Self::JavaClass => f.write_str("Java class"),
            Self::Wasm => f.write_str("WebAssembly module"),
            Self::Pdf => f.write_str("PDF document"),
            Self::Archive(kind) => write!(f, "Archive ({kind})"),
            Self::OleCompound => f.write_str("OLE compound document"),
            Self::Text => f.write_str("Text"),
            Self::Unknown => f.write_str("Unknown"),
        }
    }
}

/// Identifies a container format from its leading bytes.
#[must_use]
pub fn identify(data: &[u8]) -> FileFormat {
    if data.starts_with(b"MZ") {
        return if has_pe_header(data) {
            FileFormat::Pe
        } else {
            FileFormat::DosExecutable
        };
    }
    if data.starts_with(b"\x7fELF") {
        return FileFormat::Elf;
    }
    if data.starts_with(b"\x00asm") {
        return FileFormat::Wasm;
    }
    if data.starts_with(b"%PDF-") {
        return FileFormat::Pdf;
    }
    if data.starts_with(b"PK\x03\x04")
        || data.starts_with(b"PK\x05\x06")
        || data.starts_with(b"PK\x07\x08")
    {
        return FileFormat::Archive(ArchiveKind::Zip);
    }
    if data.starts_with(b"\x1f\x8b") {
        return FileFormat::Archive(ArchiveKind::Gzip);
    }
    if data.starts_with(b"BZh") {
        return FileFormat::Archive(ArchiveKind::Bzip2);
    }
    if data.starts_with(b"\xfd7zXZ\x00") {
        return FileFormat::Archive(ArchiveKind::Xz);
    }
    if data.starts_with(b"7z\xbc\xaf\x27\x1c") {
        return FileFormat::Archive(ArchiveKind::SevenZip);
    }
    if data.starts_with(b"Rar!\x1a\x07") {
        return FileFormat::Archive(ArchiveKind::Rar);
    }
    if data.len() > 262 && &data[257..262] == b"ustar" {
        return FileFormat::Archive(ArchiveKind::Tar);
    }
    if data.starts_with(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1") {
        return FileFormat::OleCompound;
    }

    if let Some(format) = macho_magic(data) {
        return format;
    }

    if looks_like_text(data) {
        FileFormat::Text
    } else {
        FileFormat::Unknown
    }
}

fn has_pe_header(data: &[u8]) -> bool {
    let Some(offset) = crate::bytes::u32_le(data, 0x3c).map(|value| value as usize) else {
        return false;
    };
    data.get(offset..offset.saturating_add(4))
        .is_some_and(|signature| signature == b"PE\0\0")
}

fn macho_magic(data: &[u8]) -> Option<FileFormat> {
    let magic: [u8; 4] = data.get(..4)?.try_into().ok()?;
    match magic {
        [0xfe, 0xed, 0xfa, 0xce]
        | [0xce, 0xfa, 0xed, 0xfe]
        | [0xfe, 0xed, 0xfa, 0xcf]
        | [0xcf, 0xfa, 0xed, 0xfe] => Some(FileFormat::MachO),
        [0xbe, 0xba, 0xfe, 0xca] | [0xca, 0xfe, 0xba, 0xbf] => Some(FileFormat::MachOFat),
        // Java class files and big-endian universal binaries share the
        // 0xCAFEBABE magic. The minor/major version fields of a class file
        // occupy the same bytes as the architecture count of a fat header.
        [0xca, 0xfe, 0xba, 0xbe] => {
            let major = crate::bytes::u16_be(data, 6)?;
            let architectures = crate::bytes::u32_be(data, 4)?;
            if (45..=120).contains(&major) && !(1..=32).contains(&architectures) {
                Some(FileFormat::JavaClass)
            } else if (1..=32).contains(&architectures) {
                Some(FileFormat::MachOFat)
            } else if (45..=120).contains(&major) {
                Some(FileFormat::JavaClass)
            } else {
                Some(FileFormat::MachOFat)
            }
        }
        _ => None,
    }
}

fn looks_like_text(data: &[u8]) -> bool {
    if data.is_empty() {
        return true;
    }
    if data.starts_with(&[0xff, 0xfe]) || data.starts_with(&[0xfe, 0xff]) {
        // UTF-16 text has NUL bytes but is still textual.
        return true;
    }

    let sample = &data[..data.len().min(8192)];
    if std::str::from_utf8(sample).is_err() {
        // A multi-byte character may be cut at the sample boundary; accept
        // that case but reject genuinely invalid UTF-8.
        let error = std::str::from_utf8(sample).unwrap_err();
        let truncated_at_boundary =
            data.len() > sample.len() && error.valid_up_to().saturating_add(4) > sample.len();
        if !truncated_at_boundary {
            return false;
        }
    }

    let mut control_bytes = 0usize;
    for &byte in sample {
        if byte == 0 {
            return false;
        }
        if byte < 0x20 && !matches!(byte, b'\n' | b'\r' | b'\t' | 0x0c) {
            control_bytes += 1;
        }
    }
    control_bytes * 100 <= sample.len() * 2
}

#[cfg(test)]
mod tests {
    use super::{ArchiveKind, FileFormat, identify};

    #[test]
    fn identifies_common_magics() {
        assert_eq!(identify(b"%PDF-1.7"), FileFormat::Pdf);
        assert_eq!(
            identify(b"PK\x03\x04rest"),
            FileFormat::Archive(ArchiveKind::Zip)
        );
        assert_eq!(
            identify(&[0x1f, 0x8b, 0x08, 0x00]),
            FileFormat::Archive(ArchiveKind::Gzip)
        );
        assert_eq!(identify(b"\x7fELF..."), FileFormat::Elf);
        assert_eq!(identify(b"\x00asm\x01\x00\x00\x00"), FileFormat::Wasm);
    }

    #[test]
    fn identifies_pe_and_dos_executables() {
        let pe = crate::fixtures::pe_executable();
        assert_eq!(identify(&pe), FileFormat::Pe);
        let dos = b"MZ\x90\x00";
        assert_eq!(identify(dos), FileFormat::DosExecutable);
    }

    #[test]
    fn distinguishes_java_class_from_fat_macho() {
        let java_class = [0xca, 0xfe, 0xba, 0xbe, 0x00, 0x00, 0x00, 0x34];
        assert_eq!(identify(&java_class), FileFormat::JavaClass);

        let fat = crate::fixtures::macho_fat(2);
        assert_eq!(identify(&fat), FileFormat::MachOFat);
    }

    #[test]
    fn identifies_text_and_binary() {
        assert_eq!(identify(b"hello\nworld\n"), FileFormat::Text);
        assert_eq!(identify(&[0x00, 0x01, 0x02, 0x03]), FileFormat::Unknown);
    }

    #[test]
    fn empty_input_is_text() {
        assert_eq!(identify(&[]), FileFormat::Text);
    }
}
