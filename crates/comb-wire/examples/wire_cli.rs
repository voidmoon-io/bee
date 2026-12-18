//! A one-shot JSON front end to the codec, for model tests (`test/tear/wire.tear.ts`).
//!
//! Reads one request from stdin:
//!
//! ```json
//! {"first": "ethernet", "hex": "ffff…", "edit": {"set": {"path": "ipv4.ttl", "value": {"uint": 1}}}}
//! ```
//!
//! `edit` is optional: `{"set": {path, value}}` or `{"auto": {path}}`. The edit is applied to the
//! captured-view dissection, which is then built. The reply describes the resulting frame: how it
//! dissects, and whether it rebuilds byte-for-byte in both views and through JSON.

use std::io::Read;

use comb_wire::{DissectOptions, FieldState, Packet, Registry, SliceBy, Value};
use serde::Deserialize;
use serde_json::{json, Value as Json};

#[derive(Deserialize)]
struct Request {
    first: String,
    hex: String,
    #[serde(default)]
    edit: Option<Edit>,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Edit {
    Set { path: String, value: Value },
    Auto { path: String },
}

fn main() {
    let mut input = String::new();
    std::io::stdin().read_to_string(&mut input).expect("stdin");
    let req: Request = serde_json::from_str(&input).expect("a request");
    let r = Registry::standard();
    let mut frame = decode(&req.hex).expect("hex");

    let mut edit_error = None;
    if let Some(edit) = &req.edit {
        let mut pkt = r.dissect(&req.first, &frame, &DissectOptions::default());
        let applied = match edit {
            Edit::Set { path, value } => r.set(&mut pkt, path, value.clone()),
            Edit::Auto { path } => pkt.auto(path),
        };
        match applied
            .map_err(|e| e.to_string())
            .and_then(|()| r.build(&pkt).map_err(|e| e.to_string()))
        {
            Ok(built) => frame = built,
            Err(e) => edit_error = Some(e),
        }
    }

    let views = [SliceBy::Captured, SliceBy::Declared].map(|slice_by| {
        let pkt = r.dissect(
            &req.first,
            &frame,
            &DissectOptions {
                slice_by,
                ..DissectOptions::default()
            },
        );
        let exact = r.build(&pkt).ok().as_deref() == Some(&frame[..]);
        let back: Packet =
            serde_json::from_str(&serde_json::to_string(&pkt).unwrap()).expect("json");
        let json_exact = r.build(&back).ok().as_deref() == Some(&frame[..]);
        (pkt, exact, json_exact)
    });
    let [(pkt, captured_exact, captured_json), (_, declared_exact, declared_json)] = views;

    let reply = json!({
        "hex": encode(&frame),
        "edit_error": edit_error,
        "captured_exact": captured_exact,
        "declared_exact": declared_exact,
        "json_exact": captured_json && declared_json,
        "kinds": pkt.layers.iter().map(|l| l.kind.clone()).collect::<Vec<_>>(),
        "fields": fields(&pkt),
        "anomalies": pkt.anomalies().iter().map(|(l, a)| format!("{l}: {a:?}")).collect::<Vec<_>>(),
    });
    println!("{reply}");
}

/// Every uint field, with its path, width, value and state.
fn fields(pkt: &Packet) -> Vec<Json> {
    let mut out = Vec::new();
    for (i, l) in pkt.layers.iter().enumerate() {
        let total = pkt.layers.iter().filter(|m| m.kind == l.kind).count();
        let prefix = if total == 1 {
            l.kind.clone()
        } else {
            let nth = pkt.layers[..i].iter().filter(|m| m.kind == l.kind).count();
            format!("{}[{nth}]", l.kind)
        };
        for f in &l.fields {
            let Value::Uint(v) = f.value else { continue };
            out.push(json!({
                "path": format!("{prefix}.{}", f.name),
                "bits": f.bit_len,
                "offset": f.bit_offset,
                "expected": f.expected.as_ref().and_then(Value::as_uint),
                "value": v,
                "state": match f.state {
                    FieldState::Plain => "plain",
                    FieldState::Auto => "auto",
                    FieldState::Pinned => "pinned",
                    FieldState::PreserveStale => "preserve_stale",
                },
            }));
        }
    }
    out
}

fn decode(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}

fn encode(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
