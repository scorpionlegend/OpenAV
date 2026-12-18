//! Structural characteristics worth surfacing to a detector.

use serde::Serialize;

/// Kind of notable characteristic found during analysis.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum IndicatorKind {
    /// A header claimed a format but could not be parsed safely.
    MalformedExecutable,
    /// A PE section is both writable and executable.
    PeWritableExecutableSection,
    /// A PE section name matches known packer/protector conventions.
    PePackedSectionName,
    /// A PE section has very high entropy, suggesting packing or encryption.
    PeHighEntropySection,
    /// The PE entry point lies outside every section.
    PeEntryPointOutsideSections,
    /// A PE imports APIs commonly abused by malware.
    PeSuspiciousImportApi,
    /// An ELF loadable segment is both writable and executable.
    ElfWritableExecutableSegment,
    /// The ELF stack segment is marked executable.
    ElfExecutableStack,
    /// A Mach-O load-command table is inconsistent.
    MachOMalformed,
    /// A Mach-O segment is both writable and executable.
    MachOWritableExecutableSegment,
    /// A PDF contains JavaScript.
    PdfJavaScript,
    /// A PDF has an automatic action.
    PdfAutoAction,
    /// A PDF has a launch action.
    PdfLaunchAction,
    /// A PDF embeds a file or rich media.
    PdfEmbeddedFile,
    /// An OLE document contains VBA macros.
    OfficeMacros,
    /// An OLE document contains an embedded object.
    OfficeEmbeddedObject,
    /// An OLE document is encrypted.
    OfficeEncrypted,
    /// A script contains obfuscation or dynamic-evaluation primitives.
    ScriptObfuscation,
    /// A script references risky APIs or interpreters.
    ScriptSuspiciousApi,
    /// A script combines download and execution primitives.
    ScriptDownloadExecute,
    /// A script contains a long base64-like blob.
    ScriptEncodedContent,
}

impl IndicatorKind {
    /// Stable lowercase identifier used in reports.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MalformedExecutable => "malformed-executable",
            Self::PeWritableExecutableSection => "pe-writable-executable-section",
            Self::PePackedSectionName => "pe-packed-section-name",
            Self::PeHighEntropySection => "pe-high-entropy-section",
            Self::PeEntryPointOutsideSections => "pe-entry-point-outside-sections",
            Self::PeSuspiciousImportApi => "pe-suspicious-import-api",
            Self::ElfWritableExecutableSegment => "elf-writable-executable-segment",
            Self::ElfExecutableStack => "elf-executable-stack",
            Self::MachOMalformed => "macho-malformed",
            Self::MachOWritableExecutableSegment => "macho-writable-executable-segment",
            Self::PdfJavaScript => "pdf-javascript",
            Self::PdfAutoAction => "pdf-auto-action",
            Self::PdfLaunchAction => "pdf-launch-action",
            Self::PdfEmbeddedFile => "pdf-embedded-file",
            Self::OfficeMacros => "office-macros",
            Self::OfficeEmbeddedObject => "office-embedded-object",
            Self::OfficeEncrypted => "office-encrypted",
            Self::ScriptObfuscation => "script-obfuscation",
            Self::ScriptSuspiciousApi => "script-suspicious-api",
            Self::ScriptDownloadExecute => "script-download-execute",
            Self::ScriptEncodedContent => "script-encoded-content",
        }
    }
}

impl std::fmt::Display for IndicatorKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One notable characteristic with a human-readable explanation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Indicator {
    /// Machine-stable category.
    pub kind: IndicatorKind,
    /// Why the characteristic was flagged.
    pub description: String,
}

impl Indicator {
    /// Creates an indicator.
    #[must_use]
    pub fn new(kind: IndicatorKind, description: impl Into<String>) -> Self {
        Self {
            kind,
            description: description.into(),
        }
    }
}
