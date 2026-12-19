//! The traffic marker: every request the session sends a target carries `X-Bee-Session: <session
//! id>`, so the target's owner can recognise a bee test in their logs, tie it to the operator's
//! exchange store, and block it.
//!
//! The worker sets it, so neither the model nor a tool can leave it out: it replaces any value the
//! request already carries (a replayed exchange from another session, or a client trying to pass
//! as someone else), and it is set again after an intercept rule rewrites a request, so a rule
//! cannot remove it either. It is on every path the worker can see into: plain-HTTP forwarding,
//! requests decrypted on an inspected tunnel, and model-originated sends, replays and fuzz
//! variants. An opaque tunnel (a target not in `inspect`, or an egress host) is encrypted end to
//! end and cannot be marked; egress traffic is not test traffic and is never marked.
//!
//! The marker is not a secret and not an authenticator — anyone can send the header. It is a
//! courtesy to the target's owner, recorded in the exchange like any other header.

use hyper::header::{HeaderMap, HeaderName, HeaderValue};

/// The header name. Fixed: an owner who blocks it once blocks every bee session.
pub const HEADER: &str = "X-Bee-Session";

/// The longest marker value; a longer session id is cut.
const MAX_VALUE: usize = 128;

/// The marker value for a session: its id, reduced to characters safe in a header and in logs.
pub fn value(session_id: &str) -> HeaderValue {
    let v: String = session_id
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        .take(MAX_VALUE)
        .collect();
    let v = if v.is_empty() { "bee".to_string() } else { v };
    HeaderValue::from_str(&v).expect("only token characters remain")
}

/// Set the marker on parsed headers, replacing every value already there.
pub fn mark_headers(headers: &mut HeaderMap, value: &HeaderValue) {
    headers.insert(HeaderName::from_static("x-bee-session"), value.clone());
}

/// Set the marker on a raw request (or request head): drop every header line that names it, and
/// insert one right after the request line, with the request line's own line ending. Nothing else
/// changes — the body, the order and case of the other headers, any framing a test is probing.
///
/// A request with no line ending at all is returned unchanged; it is not a request the raw writer
/// will send (`validate_single_request` refuses it).
pub fn mark_raw(raw: &[u8], value: &HeaderValue) -> Vec<u8> {
    let Some(first) = raw.iter().position(|&b| b == b'\n') else {
        return raw.to_vec();
    };
    let eol: &[u8] = if first > 0 && raw[first - 1] == b'\r' {
        b"\r\n"
    } else {
        b"\n"
    };
    let mut out = Vec::with_capacity(raw.len() + HEADER.len() + value.len() + 4);
    out.extend_from_slice(&raw[..=first]);
    out.extend_from_slice(HEADER.as_bytes());
    out.extend_from_slice(b": ");
    out.extend_from_slice(value.as_bytes());
    out.extend_from_slice(eol);

    let mut pos = first + 1;
    // Whether the last header line was a marker, so its obs-fold continuation lines go with it.
    let mut dropping = false;
    while pos < raw.len() {
        let end = raw[pos..]
            .iter()
            .position(|&b| b == b'\n')
            .map_or(raw.len(), |i| pos + i + 1);
        let line = &raw[pos..end];
        let content = line
            .strip_suffix(b"\n")
            .map(|l| l.strip_suffix(b"\r").unwrap_or(l))
            .unwrap_or(line);
        if content.is_empty() {
            // The blank line ending the head: it and the body pass through untouched.
            out.extend_from_slice(&raw[pos..]);
            return out;
        }
        let continuation = matches!(content[0], b' ' | b'\t');
        if continuation {
            if !dropping {
                out.extend_from_slice(line);
            }
        } else {
            dropping = names_marker(content);
            if !dropping {
                out.extend_from_slice(line);
            }
        }
        pos = end;
    }
    out
}

fn names_marker(line: &[u8]) -> bool {
    line.iter().position(|&b| b == b':').is_some_and(|i| {
        line[..i]
            .trim_ascii()
            .eq_ignore_ascii_case(HEADER.as_bytes())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(s: &str) -> HeaderValue {
        value(s)
    }

    #[test]
    fn the_value_keeps_only_token_characters() {
        assert_eq!(v("repl-1700000000-ab12"), "repl-1700000000-ab12");
        assert_eq!(v("a b\r\nX-Evil: 1"), "abX-Evil1");
        assert_eq!(v(""), "bee");
        assert_eq!(v(&"x".repeat(500)).len(), MAX_VALUE);
    }

    #[test]
    fn the_marker_goes_after_the_request_line_and_the_rest_is_untouched() {
        let raw = b"POST /a HTTP/1.1\r\nHost: t\r\nContent-Length: 2\r\n\r\nhi";
        assert_eq!(
            mark_raw(raw, &v("s1")),
            b"POST /a HTTP/1.1\r\nX-Bee-Session: s1\r\nHost: t\r\nContent-Length: 2\r\n\r\nhi"
        );
    }

    #[test]
    fn a_bare_lf_request_gets_a_bare_lf_marker() {
        let raw = b"GET / HTTP/1.1\nHost: t\n\n";
        assert_eq!(
            mark_raw(raw, &v("s1")),
            b"GET / HTTP/1.1\nX-Bee-Session: s1\nHost: t\n\n"
        );
    }

    #[test]
    fn every_existing_marker_is_replaced_whatever_its_case_or_spacing() {
        let raw = b"GET / HTTP/1.1\r\nx-bee-session: other\r\nHost: t\r\nX-BEE-SESSION : x\r\n \
                    folded\r\nAccept: */*\r\n\r\n";
        assert_eq!(
            mark_raw(raw, &v("s1")),
            b"GET / HTTP/1.1\r\nX-Bee-Session: s1\r\nHost: t\r\nAccept: */*\r\n\r\n"
        );
    }

    #[test]
    fn a_header_in_the_body_is_not_touched() {
        let raw = b"POST / HTTP/1.1\r\nHost: t\r\n\r\nX-Bee-Session: in-body\r\n";
        let marked = mark_raw(raw, &v("s1"));
        assert!(marked.ends_with(b"\r\n\r\nX-Bee-Session: in-body\r\n"));
        assert_eq!(
            marked
                .windows(HEADER.len())
                .filter(|w| *w == HEADER.as_bytes())
                .count(),
            2
        );
    }

    #[test]
    fn a_head_without_its_blank_line_is_still_marked() {
        assert_eq!(
            mark_raw(b"GET / HTTP/1.1\r\nX-Bee-Session: old\r\nHost: t", &v("s1")),
            b"GET / HTTP/1.1\r\nX-Bee-Session: s1\r\nHost: t"
        );
    }

    #[test]
    fn a_request_with_no_line_ending_is_left_alone() {
        assert_eq!(mark_raw(b"GET / HTTP/1.1", &v("s1")), b"GET / HTTP/1.1");
    }

    #[test]
    fn parsed_headers_end_with_exactly_one_marker() {
        let mut h = HeaderMap::new();
        h.append("x-bee-session", HeaderValue::from_static("a"));
        h.append("X-Bee-Session", HeaderValue::from_static("b"));
        mark_headers(&mut h, &v("s1"));
        let all: Vec<_> = h.get_all("x-bee-session").iter().collect();
        assert_eq!(all, vec![&v("s1")]);
    }
}
