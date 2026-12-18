//! Document indicators for PDF and OLE/Office files.
//!
//! Detection is keyword based over the bounded header. Nothing is
//! decompressed or rendered, and no document parser is trusted with more
//! than the analyzed prefix. The indicators are facts for the heuristic
//! engine, not verdicts.

use crate::indicator::{Indicator, IndicatorKind};

/// PDF name tokens only count when followed by a delimiter, so `/js` does
/// not match `/jscript`.
fn has_pdf_name(text: &str, name: &str) -> bool {
    text.match_indices(name).any(|(index, _)| {
        text[index + name.len()..]
            .chars()
            .next()
            .is_none_or(|next| !next.is_ascii_alphanumeric())
    })
}

/// Extracts indicators from a PDF header/prefix.
pub(crate) fn analyze_pdf(header: &[u8]) -> Vec<Indicator> {
    let text = String::from_utf8_lossy(header).to_ascii_lowercase();
    let mut indicators = Vec::new();

    if text.contains("/javascript") || has_pdf_name(&text, "/js") {
        indicators.push(Indicator::new(
            IndicatorKind::PdfJavaScript,
            "PDF contains JavaScript",
        ));
    }
    if text.contains("/openaction") || has_pdf_name(&text, "/aa") {
        indicators.push(Indicator::new(
            IndicatorKind::PdfAutoAction,
            "PDF has an automatic action (/OpenAction or /AA)",
        ));
    }
    if text.contains("/launch") {
        indicators.push(Indicator::new(
            IndicatorKind::PdfLaunchAction,
            "PDF contains a launch action",
        ));
    }
    if text.contains("/embeddedfile") || text.contains("/richmedia") {
        indicators.push(Indicator::new(
            IndicatorKind::PdfEmbeddedFile,
            "PDF embeds a file or rich media",
        ));
    }

    indicators
}

/// Extracts indicators from an OLE compound document (legacy Office, MSI).
///
/// Stream and storage names inside compound files are UTF-16LE, so printable
/// UTF-16 runs are decoded alongside the raw ASCII view.
pub(crate) fn analyze_ole(header: &[u8]) -> Vec<Indicator> {
    let ascii = String::from_utf8_lossy(header).to_ascii_lowercase();
    let utf16 = utf16le_text(header);

    let mut indicators = Vec::new();

    if utf16.contains("vba") || utf16.contains("_vba_project") || utf16.contains("macros") {
        indicators.push(Indicator::new(
            IndicatorKind::OfficeMacros,
            "OLE document contains VBA macro storage",
        ));
    }
    if utf16.contains("objectpool") || utf16.contains("package") || ascii.contains("ole10native") {
        indicators.push(Indicator::new(
            IndicatorKind::OfficeEmbeddedObject,
            "OLE document contains an embedded object",
        ));
    }
    if utf16.contains("encryptedpackage") || utf16.contains("encryptioninfo") {
        indicators.push(Indicator::new(
            IndicatorKind::OfficeEncrypted,
            "OLE document is encrypted",
        ));
    }

    indicators
}

/// Decodes printable UTF-16LE runs into a lowercase string.
fn utf16le_text(haystack: &[u8]) -> String {
    let mut text = String::new();
    let mut run: Vec<u16> = Vec::new();
    for pair in haystack.as_chunks::<2>().0 {
        let unit = u16::from_le_bytes([pair[0], pair[1]]);
        if (0x20..0x7f).contains(&unit) {
            run.push(unit);
        } else if !run.is_empty() {
            text.push_str(&String::from_utf16_lossy(&run));
            text.push('\n');
            run.clear();
        }
    }
    if !run.is_empty() {
        text.push_str(&String::from_utf16_lossy(&run));
    }
    text.to_ascii_lowercase()
}

#[cfg(test)]
mod tests {
    use super::{analyze_ole, analyze_pdf, has_pdf_name};
    use crate::indicator::IndicatorKind;

    fn kinds(indicators: &[crate::Indicator]) -> Vec<IndicatorKind> {
        indicators.iter().map(|indicator| indicator.kind).collect()
    }

    #[test]
    fn pdf_javascript_and_open_action_are_reported() {
        let pdf = b"%PDF-1.7\n1 0 obj << /OpenAction << /S /JavaScript /JS (app.alert(1)) >> >>";
        let kinds = kinds(&analyze_pdf(pdf));
        assert!(kinds.contains(&IndicatorKind::PdfJavaScript));
        assert!(kinds.contains(&IndicatorKind::PdfAutoAction));
        assert!(!kinds.contains(&IndicatorKind::PdfLaunchAction));
    }

    #[test]
    fn pdf_launch_and_embedded_file_are_reported() {
        let pdf = b"%PDF-1.5\n/Launch /EmbeddedFile /RichMedia";
        let kinds = kinds(&analyze_pdf(pdf));
        assert!(kinds.contains(&IndicatorKind::PdfLaunchAction));
        assert!(kinds.contains(&IndicatorKind::PdfEmbeddedFile));
    }

    #[test]
    fn clean_pdf_has_no_indicators() {
        assert!(analyze_pdf(b"%PDF-1.7\n1 0 obj << /Type /Page >> endobj").is_empty());
    }

    #[test]
    fn pdf_name_matching_requires_a_delimiter() {
        assert!(has_pdf_name("/js)", "/js"));
        assert!(has_pdf_name("/js\n", "/js"));
        assert!(!has_pdf_name("/jscript", "/js"));
    }

    #[test]
    fn ole_macros_and_embedded_objects_are_reported() {
        let mut ole = vec![0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1];
        ole.extend("VBA".encode_utf16().flat_map(u16::to_le_bytes));
        ole.extend("ObjectPool".encode_utf16().flat_map(u16::to_le_bytes));
        let kinds = kinds(&analyze_ole(&ole));
        assert!(kinds.contains(&IndicatorKind::OfficeMacros));
        assert!(kinds.contains(&IndicatorKind::OfficeEmbeddedObject));
        assert!(!kinds.contains(&IndicatorKind::OfficeEncrypted));
    }

    #[test]
    fn ole_encryption_is_reported() {
        let mut ole = vec![0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1];
        ole.extend("EncryptedPackage".encode_utf16().flat_map(u16::to_le_bytes));
        let kinds = kinds(&analyze_ole(&ole));
        assert!(kinds.contains(&IndicatorKind::OfficeEncrypted));
    }

    #[test]
    fn clean_ole_has_no_indicators() {
        let ole = [0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1, 0, 0, 0, 0];
        assert!(analyze_ole(&ole).is_empty());
    }
}
