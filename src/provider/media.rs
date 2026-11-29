//! Magic-byte media detection, RFC 4648 base64 codec, and header inspection for multimodal
//! attachments (PNG, JPEG, GIF, WebP, PDF).
//!
//! Format identification is strictly magic-byte driven — never by filename extension — and bounded
//! to [`MAX_MEDIA_BYTES`] so neither `bee file-worker` nor ACP prompts can exhaust harness memory.

use crate::provider::{Attachment, MediaKind};

/// Maximum binary media attachment size accepted by `read_file` and ACP prompts (5 MiB).
pub const MAX_MEDIA_BYTES: usize = 5 * 1024 * 1024;

/// Maximum PDF page count accepted from heuristic `/Count` scanning to guard against crafted fields.
const MAX_PDF_PAGES_HEURISTIC: u32 = 10_000;

impl MediaKind {
    /// Canonical IANA MIME type for this media kind.
    pub const fn mime_type(self) -> &'static str {
        match self {
            MediaKind::ImagePng => "image/png",
            MediaKind::ImageJpeg => "image/jpeg",
            MediaKind::ImageGif => "image/gif",
            MediaKind::ImageWebp => "image/webp",
            MediaKind::Pdf => "application/pdf",
        }
    }

    /// True for image formats (`PNG`, `JPEG`, `GIF`, `WebP`).
    pub const fn is_image(self) -> bool {
        matches!(
            self,
            MediaKind::ImagePng | MediaKind::ImageJpeg | MediaKind::ImageGif | MediaKind::ImageWebp
        )
    }

    /// True for PDF documents.
    pub const fn is_pdf(self) -> bool {
        matches!(self, MediaKind::Pdf)
    }
}

impl Attachment {
    /// Parse `(width, height)` in pixels from an image attachment's base64 payload, or `None` when
    /// it is not an image or its dimensions cannot be determined.
    pub fn image_dimensions(&self) -> Option<(u32, u32)> {
        if !self.kind.is_image() {
            return None;
        }
        // PNG/GIF/WebP headers fit in the first 64 bytes; JPEG SOF markers can sit after EXIF/ICC
        // segments, so decode up to 256 KiB (or the full payload if smaller).
        let probe_cap = match self.kind {
            MediaKind::ImageJpeg => 256 * 1024,
            _ => 64,
        };
        let prefix = base64_decode_prefix(&self.data_base64, probe_cap)?;
        image_dimensions(self.kind, &prefix)
    }

    /// Estimate the page count of a PDF attachment from its decoded bytes, or `None` when it is
    /// not a PDF or page markers cannot be found (e.g. compressed object streams).
    pub fn pdf_pages(&self) -> Option<u32> {
        if !self.kind.is_pdf() {
            return None;
        }
        let bytes = base64_decode_bounded(&self.data_base64, MAX_MEDIA_BYTES).ok()?;
        pdf_page_count(&bytes)
    }

    /// Short human-readable summary of this attachment (never includes base64 bytes).
    pub fn short_description(&self) -> String {
        let name = self.name.as_deref().unwrap_or("unnamed");
        let mime = self.kind.mime_type();
        let bytes = self.byte_len;
        if let Some((w, h)) = self.image_dimensions() {
            format!("[attached {mime}: {name} ({bytes} bytes, {w}x{h})]")
        } else if let Some(pages) = self.pdf_pages() {
            let noun = if pages == 1 { "page" } else { "pages" };
            format!("[attached {mime}: {name} ({bytes} bytes, {pages} {noun})]")
        } else {
            format!("[attached {mime}: {name} ({bytes} bytes)]")
        }
    }
}

/// Detect PNG, JPEG, GIF, WebP, or PDF strictly by leading magic bytes (never by file extension).
pub fn detect_magic(head: &[u8]) -> Option<MediaKind> {
    if head.len() >= 8 && head[..8] == [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A] {
        return Some(MediaKind::ImagePng);
    }
    if head.len() >= 3 && head[0] == 0xFF && head[1] == 0xD8 && head[2] == 0xFF {
        return Some(MediaKind::ImageJpeg);
    }
    if head.len() >= 6 && (&head[..6] == b"GIF87a" || &head[..6] == b"GIF89a") {
        return Some(MediaKind::ImageGif);
    }
    if head.len() >= 12 && &head[..4] == b"RIFF" && &head[8..12] == b"WEBP" {
        return Some(MediaKind::ImageWebp);
    }
    if head.len() >= 5 && &head[..5] == b"%PDF-" {
        return Some(MediaKind::Pdf);
    }
    None
}

/// Format a concise model-facing text description for an attachment whose raw bytes are at hand.
pub fn describe_bytes(kind: MediaKind, path: &str, bytes: &[u8]) -> String {
    let mime = kind.mime_type();
    let len = bytes.len();
    if kind.is_image() {
        if let Some((w, h)) = image_dimensions(kind, bytes) {
            return format!("[attached {mime}: {path} ({len} bytes, {w}x{h})]");
        }
    } else if kind.is_pdf() {
        if let Some(pages) = pdf_page_count(bytes) {
            let noun = if pages == 1 { "page" } else { "pages" };
            return format!("[attached {mime}: {path} ({len} bytes, {pages} {noun})]");
        }
    }
    format!("[attached {mime}: {path} ({len} bytes)]")
}

/// Parse `(width, height)` in pixels from raw image bytes, returning `None` if malformed or
/// truncated.
pub fn image_dimensions(kind: MediaKind, bytes: &[u8]) -> Option<(u32, u32)> {
    match kind {
        MediaKind::ImagePng => png_dimensions(bytes),
        MediaKind::ImageGif => gif_dimensions(bytes),
        MediaKind::ImageWebp => webp_dimensions(bytes),
        MediaKind::ImageJpeg => jpeg_dimensions(bytes),
        MediaKind::Pdf => None,
    }
}

fn png_dimensions(bytes: &[u8]) -> Option<(u32, u32)> {
    if bytes.len() < 24
        || bytes[..8] != [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]
        || &bytes[12..16] != b"IHDR"
    {
        return None;
    }
    let w = u32::from_be_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
    let h = u32::from_be_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
    (w > 0 && h > 0).then_some((w, h))
}

fn gif_dimensions(bytes: &[u8]) -> Option<(u32, u32)> {
    if bytes.len() < 10 || (&bytes[..6] != b"GIF87a" && &bytes[..6] != b"GIF89a") {
        return None;
    }
    let w = u32::from(u16::from_le_bytes([bytes[6], bytes[7]]));
    let h = u32::from(u16::from_le_bytes([bytes[8], bytes[9]]));
    (w > 0 && h > 0).then_some((w, h))
}

fn webp_dimensions(bytes: &[u8]) -> Option<(u32, u32)> {
    if bytes.len() < 16 || &bytes[..4] != b"RIFF" || &bytes[8..12] != b"WEBP" {
        return None;
    }
    let (w, h) = match &bytes[12..16] {
        b"VP8 " => {
            if bytes.len() < 30 || bytes[23..26] != [0x9d, 0x01, 0x2a] {
                return None;
            }
            let w = u32::from(u16::from_le_bytes([bytes[26], bytes[27]]) & 0x3fff);
            let h = u32::from(u16::from_le_bytes([bytes[28], bytes[29]]) & 0x3fff);
            (w, h)
        }
        b"VP8L" => {
            if bytes.len() < 25 || bytes[20] != 0x2f {
                return None;
            }
            let bits = u32::from_le_bytes([bytes[21], bytes[22], bytes[23], bytes[24]]);
            let w = (bits & 0x3fff) + 1;
            let h = ((bits >> 14) & 0x3fff) + 1;
            (w, h)
        }
        b"VP8X" => {
            if bytes.len() < 30 {
                return None;
            }
            let w = u32::from_le_bytes([bytes[24], bytes[25], bytes[26], 0]) + 1;
            let h = u32::from_le_bytes([bytes[27], bytes[28], bytes[29], 0]) + 1;
            (w, h)
        }
        _ => return None,
    };
    (w > 0 && h > 0).then_some((w, h))
}

fn jpeg_dimensions(bytes: &[u8]) -> Option<(u32, u32)> {
    if bytes.len() < 4 || bytes[0] != 0xFF || bytes[1] != 0xD8 {
        return None;
    }
    let mut i = 2usize;
    while i < bytes.len() {
        if bytes[i] != 0xFF {
            return None;
        }
        while i < bytes.len() && bytes[i] == 0xFF {
            i += 1;
        }
        if i >= bytes.len() {
            return None;
        }
        let marker = bytes[i];
        i += 1;
        // End of image or start of entropy-coded scan: no SOF found before scan data.
        if marker == 0xD9 || marker == 0xDA {
            return None;
        }
        // Standalone markers carry no length field.
        if marker == 0x00 || marker == 0x01 || (0xD0..=0xD8).contains(&marker) {
            continue;
        }
        if i + 2 > bytes.len() {
            return None;
        }
        let seg_len = usize::from(u16::from_be_bytes([bytes[i], bytes[i + 1]]));
        if seg_len < 2 || i + seg_len > bytes.len() {
            return None;
        }
        if matches!(
            marker,
            0xC0..=0xC3 | 0xC5..=0xC7 | 0xC9..=0xCB | 0xCD..=0xCF
        ) {
            if seg_len < 7 {
                return None;
            }
            let h = u32::from(u16::from_be_bytes([bytes[i + 3], bytes[i + 4]]));
            let w = u32::from(u16::from_be_bytes([bytes[i + 5], bytes[i + 6]]));
            return (w > 0 && h > 0).then_some((w, h));
        }
        i += seg_len;
    }
    None
}

/// Estimate the page count of a PDF from raw bytes by counting `/Type /Page` leaf dictionaries
/// (excluding `/Type /Pages`), falling back to the largest `/Count <N>` entry if none appear
/// uncompressed. Returns `None` when the PDF structure cannot be inspected.
pub fn pdf_page_count(bytes: &[u8]) -> Option<u32> {
    if bytes.len() < 5 || &bytes[..5] != b"%PDF-" {
        return None;
    }
    let mut pages = 0u32;
    let mut i = 0usize;
    while i + 5 <= bytes.len() {
        if &bytes[i..i + 5] == b"/Type" {
            let mut j = i + 5;
            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            if j + 5 <= bytes.len() && &bytes[j..j + 5] == b"/Page" {
                let after = bytes.get(j + 5).copied();
                let is_leaf = after.is_none_or(|b| !b.is_ascii_alphanumeric() && b != b'_');
                if is_leaf {
                    pages = pages.saturating_add(1);
                    i = j + 5;
                    continue;
                }
            }
        }
        i += 1;
    }
    if pages > 0 {
        return Some(pages.min(MAX_PDF_PAGES_HEURISTIC));
    }

    // Fallback: look for `/Count <digits>` in a `/Pages` catalog dictionary.
    let mut max_count = 0u32;
    let mut k = 0usize;
    while k + 6 <= bytes.len() {
        if &bytes[k..k + 6] == b"/Count" {
            let mut j = k + 6;
            if j < bytes.len() && bytes[j].is_ascii_whitespace() {
                while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
                let start = j;
                while j < bytes.len() && bytes[j].is_ascii_digit() {
                    j += 1;
                }
                if j > start {
                    if let Ok(s) = std::str::from_utf8(&bytes[start..j]) {
                        if let Ok(n) = s.parse::<u32>() {
                            if n > 0 && n <= MAX_PDF_PAGES_HEURISTIC {
                                max_count = max_count.max(n);
                            }
                        }
                    }
                }
                k = j;
                continue;
            }
        }
        k += 1;
    }
    (max_count > 0).then_some(max_count)
}

/// Errors from [`base64_decode_bounded`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Base64Error {
    Invalid,
    TooLarge { limit: usize },
}

impl std::fmt::Display for Base64Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Base64Error::Invalid => f.write_str("invalid base64 payload"),
            Base64Error::TooLarge { limit } => {
                write!(f, "decoded payload exceeds the {limit}-byte limit")
            }
        }
    }
}

/// Encode `input` using standard RFC 4648 base64 (`+`, `/`, `=` padding).
pub fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = u32::from(*chunk.get(1).unwrap_or(&0));
        let b2 = u32::from(*chunk.get(2).unwrap_or(&0));
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3f) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((triple >> 6) & 0x3f) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(triple & 0x3f) as usize] as char
        } else {
            '='
        });
    }
    out
}

fn b64_val(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// Decode standard RFC 4648 base64 (ignoring ASCII whitespace), refusing any payload whose decoded
/// length exceeds `max_bytes` before allocating for it.
pub fn base64_decode_bounded(input: &str, max_bytes: usize) -> Result<Vec<u8>, Base64Error> {
    let mut out = Vec::new();
    let mut quad = [0u8; 4];
    let mut qlen = 0usize;
    let mut saw_pad = false;

    for &b in input.as_bytes() {
        if b.is_ascii_whitespace() {
            continue;
        }
        if saw_pad {
            return Err(Base64Error::Invalid);
        }
        quad[qlen] = b;
        qlen += 1;
        if qlen == 4 {
            decode_quad(quad, &mut out, max_bytes, &mut saw_pad)?;
            qlen = 0;
        }
    }

    match qlen {
        0 => Ok(out),
        1 => Err(Base64Error::Invalid),
        2 => {
            let v0 = b64_val(quad[0]).ok_or(Base64Error::Invalid)?;
            let v1 = b64_val(quad[1]).ok_or(Base64Error::Invalid)?;
            if out.len() + 1 > max_bytes {
                return Err(Base64Error::TooLarge { limit: max_bytes });
            }
            out.push((v0 << 2) | (v1 >> 4));
            Ok(out)
        }
        3 => {
            let v0 = b64_val(quad[0]).ok_or(Base64Error::Invalid)?;
            let v1 = b64_val(quad[1]).ok_or(Base64Error::Invalid)?;
            let v2 = b64_val(quad[2]).ok_or(Base64Error::Invalid)?;
            if out.len() + 2 > max_bytes {
                return Err(Base64Error::TooLarge { limit: max_bytes });
            }
            out.push((v0 << 2) | (v1 >> 4));
            out.push((v1 << 4) | (v2 >> 2));
            Ok(out)
        }
        _ => unreachable!(),
    }
}

fn decode_quad(
    quad: [u8; 4],
    out: &mut Vec<u8>,
    max_bytes: usize,
    saw_pad: &mut bool,
) -> Result<(), Base64Error> {
    let v0 = b64_val(quad[0]).ok_or(Base64Error::Invalid)?;
    let v1 = b64_val(quad[1]).ok_or(Base64Error::Invalid)?;
    match (quad[2], quad[3]) {
        (b'=', b'=') => {
            *saw_pad = true;
            if out.len() + 1 > max_bytes {
                return Err(Base64Error::TooLarge { limit: max_bytes });
            }
            out.push((v0 << 2) | (v1 >> 4));
        }
        (c2, b'=') => {
            *saw_pad = true;
            let v2 = b64_val(c2).ok_or(Base64Error::Invalid)?;
            if out.len() + 2 > max_bytes {
                return Err(Base64Error::TooLarge { limit: max_bytes });
            }
            out.push((v0 << 2) | (v1 >> 4));
            out.push((v1 << 4) | (v2 >> 2));
        }
        (c2, c3) => {
            let v2 = b64_val(c2).ok_or(Base64Error::Invalid)?;
            let v3 = b64_val(c3).ok_or(Base64Error::Invalid)?;
            if out.len() + 3 > max_bytes {
                return Err(Base64Error::TooLarge { limit: max_bytes });
            }
            out.push((v0 << 2) | (v1 >> 4));
            out.push((v1 << 4) | (v2 >> 2));
            out.push((v2 << 6) | v3);
        }
    }
    Ok(())
}

/// Decode up to the first `max_bytes` of a standard base64 payload without decoding the rest.
/// Returns `None` if the prefix contains invalid base64.
pub fn base64_decode_prefix(input: &str, max_bytes: usize) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(max_bytes.min(256));
    let mut quad = [0u8; 4];
    let mut qlen = 0usize;
    let mut saw_pad = false;

    for &b in input.as_bytes() {
        if out.len() >= max_bytes {
            break;
        }
        if b.is_ascii_whitespace() {
            continue;
        }
        if saw_pad {
            return None;
        }
        quad[qlen] = b;
        qlen += 1;
        if qlen == 4 {
            let mut tmp = Vec::with_capacity(3);
            decode_quad(quad, &mut tmp, 3, &mut saw_pad).ok()?;
            let take = tmp.len().min(max_bytes.saturating_sub(out.len()));
            out.extend_from_slice(&tmp[..take]);
            qlen = 0;
        }
    }
    if out.len() < max_bytes {
        match qlen {
            0 => {}
            1 => return None,
            2 => {
                let v0 = b64_val(quad[0])?;
                let v1 = b64_val(quad[1])?;
                out.push((v0 << 2) | (v1 >> 4));
            }
            3 => {
                let v0 = b64_val(quad[0])?;
                let v1 = b64_val(quad[1])?;
                let v2 = b64_val(quad[2])?;
                out.push((v0 << 2) | (v1 >> 4));
                if out.len() < max_bytes {
                    out.push((v1 << 4) | (v2 >> 2));
                }
            }
            _ => unreachable!(),
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a minimal valid PNG header with the given dimensions.
    pub(crate) fn fake_png(w: u32, h: u32) -> Vec<u8> {
        let mut v = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
        v.extend_from_slice(&13u32.to_be_bytes());
        v.extend_from_slice(b"IHDR");
        v.extend_from_slice(&w.to_be_bytes());
        v.extend_from_slice(&h.to_be_bytes());
        v.extend_from_slice(&[8, 2, 0, 0, 0]);
        v
    }

    fn fake_gif(w: u16, h: u16) -> Vec<u8> {
        let mut v = b"GIF89a".to_vec();
        v.extend_from_slice(&w.to_le_bytes());
        v.extend_from_slice(&h.to_le_bytes());
        v
    }

    fn fake_jpeg(w: u16, h: u16) -> Vec<u8> {
        let mut v = vec![0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x04, 0x00, 0x00]; // SOI + APP0
        v.extend_from_slice(&[0xFF, 0xC0, 0x00, 0x0B, 0x08]); // SOF0
        v.extend_from_slice(&h.to_be_bytes());
        v.extend_from_slice(&w.to_be_bytes());
        v.extend_from_slice(&[0x03, 0x01, 0x11, 0x00]);
        v.extend_from_slice(&[0xFF, 0xD9]);
        v
    }

    fn fake_webp_vp8x(w: u32, h: u32) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(b"RIFF");
        v.extend_from_slice(&22u32.to_le_bytes());
        v.extend_from_slice(b"WEBP");
        v.extend_from_slice(b"VP8X");
        v.extend_from_slice(&10u32.to_le_bytes());
        v.extend_from_slice(&[0u8; 4]);
        let wm1 = (w - 1).to_le_bytes();
        let hm1 = (h - 1).to_le_bytes();
        v.extend_from_slice(&wm1[..3]);
        v.extend_from_slice(&hm1[..3]);
        v
    }

    #[test]
    fn base64_round_trips_rfc_vectors_and_rejects_bad_or_oversized() {
        for (raw, enc) in [
            (b"".as_slice(), ""),
            (b"f", "Zg=="),
            (b"fo", "Zm8="),
            (b"foo", "Zm9v"),
            (b"foob", "Zm9vYg=="),
            (b"fooba", "Zm9vYmE="),
            (b"foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(base64_encode(raw), enc);
            assert_eq!(base64_decode_bounded(enc, 1024).unwrap(), raw);
        }
        assert_eq!(
            base64_decode_bounded("Zm9v\nYmFy", 1024).unwrap(),
            b"foobar"
        );
        assert_eq!(
            base64_decode_bounded("!!!", 1024),
            Err(Base64Error::Invalid)
        );
        assert_eq!(
            base64_decode_bounded("Zg==Zg==", 1024),
            Err(Base64Error::Invalid)
        );
        assert_eq!(
            base64_decode_bounded(&base64_encode(&[0u8; 10]), 5),
            Err(Base64Error::TooLarge { limit: 5 })
        );
    }

    #[test]
    fn detect_magic_identifies_supported_formats_only() {
        assert_eq!(detect_magic(&fake_png(10, 20)), Some(MediaKind::ImagePng));
        assert_eq!(detect_magic(&fake_jpeg(10, 20)), Some(MediaKind::ImageJpeg));
        assert_eq!(detect_magic(&fake_gif(10, 20)), Some(MediaKind::ImageGif));
        assert_eq!(
            detect_magic(&fake_webp_vp8x(10, 20)),
            Some(MediaKind::ImageWebp)
        );
        assert_eq!(detect_magic(b"%PDF-1.7\n"), Some(MediaKind::Pdf));
        assert_eq!(detect_magic(b"RIFF\x00\x00\x00\x00WAVEfmt "), None);
        assert_eq!(detect_magic(b"hello world"), None);
        assert_eq!(detect_magic(b"\x00\x01\x02\x03"), None);
    }

    #[test]
    fn image_dimensions_parse_png_jpeg_gif_and_webp() {
        assert_eq!(
            image_dimensions(MediaKind::ImagePng, &fake_png(1200, 800)),
            Some((1200, 800))
        );
        assert_eq!(
            image_dimensions(MediaKind::ImageGif, &fake_gif(320, 240)),
            Some((320, 240))
        );
        assert_eq!(
            image_dimensions(MediaKind::ImageJpeg, &fake_jpeg(640, 480)),
            Some((640, 480))
        );
        assert_eq!(
            image_dimensions(MediaKind::ImageWebp, &fake_webp_vp8x(1920, 1080)),
            Some((1920, 1080))
        );
        // Truncated header falls back cleanly to None.
        assert_eq!(
            image_dimensions(MediaKind::ImagePng, &[0x89, b'P', b'N', b'G']),
            None
        );
    }

    #[test]
    fn pdf_page_count_counts_leaf_pages_and_falls_back_to_count_or_none() {
        let three_pages = b"%PDF-1.4\n1 0 obj << /Type /Pages /Count 3 >> endobj\n\
            2 0 obj << /Type /Page >> endobj\n\
            3 0 obj << /Type/Page >> endobj\n\
            4 0 obj << /Type /Page >> endobj\n";
        assert_eq!(pdf_page_count(three_pages), Some(3));

        let count_only = b"%PDF-1.7\n1 0 obj << /Type /Pages /Count 5 >> endobj\n";
        assert_eq!(pdf_page_count(count_only), Some(5));

        let opaque = b"%PDF-1.7\n%compressed stream only\n";
        assert_eq!(pdf_page_count(opaque), None);
    }
}
