//! Strategies: named, seeded recipes that expand one seed into many Cases (MOON-408).
//!
//! Every strategy compiles to the same operators a model would write by hand. Each Case records
//! the strategy, mutation seed and variant in its lineage, plus a `reason` on every operator.
//! The same seed, strategy and mutation seed always give the same Cases.
//!
//! The case count is known before anything is expanded ([`plan`]). [`expand`] refuses to go past a
//! limit, as Comb refuses runs that would exceed theirs.

use serde::{Deserialize, Serialize};

use crate::case::{Case, CaseError, Lineage, Seed, Send, Step};
use crate::desc::{FieldKind, OptionFormat, Relation};
use crate::mutate::{correct_value, layer_from_bytes, Edge, Op, OpEntry};
use crate::registry::{Registry, RAW_LAYER};
use crate::tree::{FieldState, Layer, Packet};
use crate::value::{Hex, OptionItem, OptionList, Value};

/// A strategy's name and what it does.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct StrategyInfo {
    pub name: &'static str,
    pub doc: &'static str,
    /// Whether this strategy targets parser/reassembly/recursion paths that can crash a kernel
    /// network stack. Refused on labs that share the host kernel unless explicitly enabled
    /// (ADR 0005 §4–5).
    pub kernel_crash: bool,
}

/// Every strategy, by name.
pub const STRATEGIES: &[StrategyInfo] = &[
    StrategyInfo {
        name: "length_lies",
        doc: "Pin each computed length to 0, one less, one more, its maximum and a random value.",
        kernel_crash: false,
    },
    StrategyInfo {
        name: "checksum_lies",
        doc: "Pin each checksum to 0, all ones, one more than correct, and byte-swapped.",
        kernel_crash: false,
    },
    StrategyInfo {
        name: "checksum_valid_but_wrong_field",
        doc: "Set each ordinary field of a checksummed layer to 0, all ones and its top bit, \
              with checksums recomputed, so the frame passes the checksum and carries a wrong \
              value.",
        kernel_crash: false,
    },
    StrategyInfo {
        name: "option_storm",
        doc: "Fill each options field with padding to its limit, and repeat each option as many \
              times as the header can hold.",
        kernel_crash: true,
    },
    StrategyInfo {
        name: "tlv_len_lies",
        doc: "Pin each option's length byte to 0, 1, one less, one more and 255.",
        kernel_crash: true,
    },
    StrategyInfo {
        name: "chain_depth",
        doc: "Nest each self-nesting layer (VLAN tags, IP in IP, IPv6 extension headers) 2, 8, \
              33 and 64 deep.",
        kernel_crash: true,
    },
    StrategyInfo {
        name: "ext_chain",
        doc: "Insert IPv6 extension headers in orders RFC 8200 forbids or discourages: \
              hop-by-hop not first or twice, hop-by-hop after a fragment header, two routing \
              headers, destination options three times, and the full recommended order.",
        kernel_crash: true,
    },
    StrategyInfo {
        name: "frag_overlap",
        doc: "Split the first IPv4 and IPv6 datagram into fragments: a tiny first fragment, \
              overlapping fragments with different bytes, last fragment first, a duplicate first \
              fragment, and a fragment that ends past 65,535 bytes.",
        kernel_crash: true,
    },
];

/// Look up metadata for a named strategy.
pub fn strategy_info(name: &str) -> Option<&'static StrategyInfo> {
    STRATEGIES.iter().find(|s| s.name == name)
}

/// The planned expansion of a strategy over one seed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Plan {
    pub strategy: String,
    pub count: usize,
    /// What the count is made of, such as `("length fields", 3)` and `("values each", 5)`.
    pub basis: Vec<(String, usize)>,
}

/// The result of [`expand`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Expansion {
    pub plan: Plan,
    /// Sealed cases: ids set and frames recorded.
    pub cases: Vec<Case>,
    /// Planned variants that could not be built, with why.
    pub skipped: Vec<(usize, CaseError)>,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum StrategyError {
    #[error("no strategy `{0}`; see STRATEGIES")]
    Unknown(String),
    #[error("`{strategy}` would make {planned} cases; the limit is {limit}")]
    TooMany {
        strategy: String,
        planned: usize,
        limit: usize,
    },
}

/// How many cases `strategy` makes from `seed`, without making them.
pub fn plan(reg: &Registry, strategy: &str, seed: &Seed) -> Result<Plan, StrategyError> {
    let pkt = seed.dissect(reg);
    let ctx = Ctx { reg, pkt: &pkt };
    let basis = match strategy {
        // The count doesn't depend on the random values, only on how many there are.
        "length_lies" => vec![(
            "length values".into(),
            length_lies(&ctx, &mut Rng::new(0)).len(),
        )],
        "checksum_lies" => vec![("checksum values".into(), checksum_lies(&ctx).len())],
        "checksum_valid_but_wrong_field" => vec![("field values".into(), wrong_fields(&ctx).len())],
        "option_storm" => vec![("storms".into(), storms(&ctx).len())],
        "tlv_len_lies" => vec![("option lengths".into(), tlv_len_lies(&ctx).len())],
        "chain_depth" => vec![
            ("self-nesting layers".into(), nesting_layers(&ctx).len()),
            ("depths each".into(), DEPTHS.len()),
        ],
        "ext_chain" => vec![("chains".into(), ext_chain(&ctx).len())],
        "frag_overlap" => vec![
            ("IP layers".into(), frag_targets(&ctx).len()),
            ("splits each".into(), FRAG_SPLITS.len()),
        ],
        _ => return Err(StrategyError::Unknown(strategy.to_string())),
    };
    let count = basis.iter().map(|(_, n)| *n).product();
    Ok(Plan {
        strategy: strategy.to_string(),
        count,
        basis,
    })
}

/// Make the cases `strategy` plans for `seed`, or refuse if there would be more than `limit`.
pub fn expand(
    reg: &Registry,
    strategy: &str,
    seed: &Seed,
    mutation_seed: u64,
    limit: usize,
) -> Result<Expansion, StrategyError> {
    let plan = plan(reg, strategy, seed)?;
    if plan.count > limit {
        return Err(StrategyError::TooMany {
            strategy: strategy.to_string(),
            planned: plan.count,
            limit,
        });
    }
    let pkt = seed.dissect(reg);
    let ctx = Ctx { reg, pkt: &pkt };
    let mut rng = Rng::new(mutation_seed ^ fnv(strategy.as_bytes()));
    let drafts = match strategy {
        "length_lies" => length_lies(&ctx, &mut rng),
        "checksum_lies" => checksum_lies(&ctx),
        "checksum_valid_but_wrong_field" => checksum_valid_but_wrong_field(&ctx),
        "option_storm" => option_storm(&ctx),
        "tlv_len_lies" => tlv_len_lies(&ctx),
        "chain_depth" => chain_depth(&ctx),
        "ext_chain" => ext_chain(&ctx),
        "frag_overlap" => frag_overlap(&ctx, &mut rng),
        _ => unreachable!("plan checked the name"),
    };
    debug_assert_eq!(
        drafts.len(),
        plan.count,
        "{strategy}: plan and expansion disagree"
    );
    let mut cases = Vec::new();
    let mut skipped = Vec::new();
    for (variant, steps) in drafts.into_iter().enumerate() {
        let mut case = Case::new(vec![seed.clone()]);
        case.steps = steps
            .into_iter()
            .map(|(ops, delay_us)| {
                Step::Send(Send {
                    seed: 0,
                    ops: ops.into_iter().map(|o| o.from(strategy)).collect(),
                    delay_us,
                })
            })
            .collect();
        case.lineage = Lineage {
            parent: seed.name.clone(),
            strategy: Some(strategy.to_string()),
            mutation_seed: Some(mutation_seed),
            variant: Some(variant),
        };
        match case.seal(reg) {
            Ok(_) => cases.push(case),
            Err(e) => skipped.push((variant, e)),
        }
    }
    Ok(Expansion {
        plan,
        cases,
        skipped,
    })
}

/// One planned case: its steps, each a list of operators and a delay.
type Draft = Vec<(Vec<OpEntry>, u64)>;

fn one(ops: Vec<OpEntry>) -> Draft {
    vec![(ops, 0)]
}

struct Ctx<'a> {
    reg: &'a Registry,
    pkt: &'a Packet,
}

impl Ctx<'_> {
    fn field_path(&self, li: usize, fi: usize) -> String {
        format!(
            "{}.{}",
            self.pkt.layer_path(li),
            self.pkt.layers[li].fields[fi].name
        )
    }
}

/// Small, fast and the same everywhere: SplitMix64.
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
}

fn fnv(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0xcbf2_9ce4_8422_2325u64, |h, b| {
        (h ^ u64::from(*b)).wrapping_mul(0x0000_0100_0000_01b3)
    })
}

fn op(o: Op, reason: impl Into<String>) -> OpEntry {
    OpEntry::new(o).because(reason)
}

/// Auto computed uint fields of real layers: `(layer, field, relation)`. Lengths, or checksums
/// with `checksums`.
fn computed_fields(ctx: &Ctx<'_>, checksums: bool) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    for (li, layer) in ctx.pkt.layers.iter().enumerate() {
        let Some(desc) = ctx.reg.get(&layer.kind) else {
            continue;
        };
        for (fi, (fd, f)) in desc.fields.iter().zip(&layer.fields).enumerate() {
            let wanted = match &fd.computed {
                Some(Relation::Length { .. }) => !checksums,
                Some(Relation::Checksum { .. }) => checksums,
                None => false,
            };
            if wanted && f.state == FieldState::Auto && matches!(f.value, Value::Uint(_)) {
                out.push((li, fi));
            }
        }
    }
    out
}

fn length_lies(ctx: &Ctx<'_>, rng: &mut Rng) -> Vec<Draft> {
    let mut out = Vec::new();
    for (li, fi) in computed_fields(ctx, false) {
        let path = ctx.field_path(li, fi);
        let bits = ctx.pkt.layers[li].fields[fi].bit_len;
        let max = crate::bits::mask(bits);
        // A lie has to differ from the truth, and from the other lies. Without the correct
        // value there is nothing to be one more or less than.
        let correct = correct_value(ctx.reg, ctx.pkt, crate::Fixup::default(), li, fi).ok();
        let mut taken: Vec<u64> = correct.into_iter().collect();
        let mut pins: Vec<(Option<u64>, Option<i64>, String)> = Vec::new();
        let mut add = |taken: &mut Vec<u64>, v: u64, delta: Option<i64>, reason: String| {
            if !taken.contains(&v) {
                taken.push(v);
                pins.push((delta.is_none().then_some(v), delta, reason));
            }
        };
        add(
            &mut taken,
            0,
            None,
            "claim the covered bytes are empty".into(),
        );
        if let Some(c) = correct {
            add(
                &mut taken,
                c.wrapping_sub(1) & max,
                Some(-1),
                "claim one unit less than was sent".into(),
            );
            add(
                &mut taken,
                c.wrapping_add(1) & max,
                Some(1),
                "claim one unit more than was sent".into(),
            );
        }
        add(
            &mut taken,
            max,
            None,
            format!("claim the largest length {bits} bits can say"),
        );
        // The random value steps past any value already used, so there is always one (unless
        // the field is too narrow to have a value left) and the count doesn't depend on it.
        let mut random = rng.next() & max;
        if (taken.len() as u64) <= max {
            while taken.contains(&random) {
                random = random.wrapping_add(1) & max;
            }
            add(&mut taken, random, None, "a random length".into());
        }
        for (value, delta, reason) in pins {
            out.push(one(vec![op(
                Op::Pin {
                    path: path.clone(),
                    value,
                    delta,
                },
                reason,
            )]));
        }
    }
    out
}

/// Checksums whose correct value can be computed, with that value.
fn checksums(ctx: &Ctx<'_>) -> Vec<(usize, usize, u64)> {
    computed_fields(ctx, true)
        .into_iter()
        .filter_map(|(li, fi)| {
            correct_value(ctx.reg, ctx.pkt, crate::Fixup::default(), li, fi)
                .ok()
                .map(|v| (li, fi, v))
        })
        .collect()
}

fn checksum_lies(ctx: &Ctx<'_>) -> Vec<Draft> {
    let mut out = Vec::new();
    for (li, fi, correct) in checksums(ctx) {
        let path = ctx.field_path(li, fi);
        let bits = ctx.pkt.layers[li].fields[fi].bit_len;
        let max = crate::bits::mask(bits);
        let swapped = if bits == 16 {
            u64::from((correct as u16).swap_bytes())
        } else {
            correct.swap_bytes() >> (64 - bits)
        };
        let candidates = [
            (0, None, "zero: for UDP over IPv4, \"no checksum\""),
            (max, None, "all ones: the other ones'-complement zero"),
            (correct.wrapping_add(1) & max, Some(1), "off by one"),
            (swapped, None, "the right value in the wrong byte order"),
        ];
        // A lie has to differ from the truth (a checksum like 0xa8a8 reads the same in either
        // byte order) and from the other lies.
        let mut taken = vec![correct];
        let mut pins = Vec::new();
        for (v, delta, reason) in candidates {
            if !taken.contains(&v) {
                taken.push(v);
                pins.push((delta.is_none().then_some(v), delta, reason));
            }
        }
        for (value, delta, reason) in pins {
            out.push(one(vec![op(
                Op::Pin {
                    path: path.clone(),
                    value,
                    delta,
                },
                reason,
            )]));
        }
    }
    out
}

/// `(layer, field, value)` for each ordinary uint field of a layer with an auto checksum, and
/// each distinct edge value it doesn't already hold. Next-layer fields are left alone, so the
/// stack stays the same.
fn wrong_fields(ctx: &Ctx<'_>) -> Vec<(usize, usize, u64)> {
    let mut out = Vec::new();
    let summed: std::collections::BTreeSet<usize> = computed_fields(ctx, true)
        .into_iter()
        .map(|(li, _)| li)
        .collect();
    for li in summed {
        let layer = &ctx.pkt.layers[li];
        let Some(desc) = ctx.reg.get(&layer.kind) else {
            continue;
        };
        // Fields that decide what the next layer is, or whether it is whole, change the stack.
        let mut steering: Vec<&str> = Vec::new();
        if let Some(d) = &desc.next {
            steering.push(&d.field);
            steering.extend(d.require_zero.iter().map(String::as_str));
            if let crate::desc::Partial::WhenNonzero(fs) = &d.partial {
                steering.extend(fs.iter().map(String::as_str));
            }
        }
        for (fi, (fd, f)) in desc.fields.iter().zip(&layer.fields).enumerate() {
            let (FieldKind::Uint { bits }, Value::Uint(current)) = (&fd.kind, &f.value) else {
                continue;
            };
            if fd.computed.is_some() || steering.contains(&fd.name.as_str()) {
                continue;
            }
            let mut values: Vec<u64> = [Edge::Zero, Edge::Max, Edge::Msb]
                .iter()
                .map(|e| e.value(*bits))
                .filter(|v| v != current)
                .collect();
            values.sort_unstable();
            values.dedup();
            out.extend(values.into_iter().map(|v| (li, fi, v)));
        }
    }
    out
}

fn checksum_valid_but_wrong_field(ctx: &Ctx<'_>) -> Vec<Draft> {
    wrong_fields(ctx)
        .into_iter()
        .map(|(li, fi, v)| {
            one(vec![op(
                Op::Set {
                    path: ctx.field_path(li, fi),
                    value: Value::Uint(v),
                },
                "a value the checksum vouches for but the protocol does not expect",
            )])
        })
        .collect()
}

/// Options fields of real layers: `(layer, field, format, list)`.
fn option_fields(ctx: &Ctx<'_>) -> Vec<(usize, usize, OptionFormat, OptionList)> {
    let mut out = Vec::new();
    for (li, layer) in ctx.pkt.layers.iter().enumerate() {
        let Some(desc) = ctx.reg.get(&layer.kind) else {
            continue;
        };
        for (fi, (fd, f)) in desc.fields.iter().zip(&layer.fields).enumerate() {
            if let (FieldKind::Options { format, .. }, Value::Options(list)) = (&fd.kind, &f.value)
            {
                out.push((li, fi, format.clone(), list.clone()));
            }
        }
    }
    out
}

/// One storm: `(layer, field, option to repeat)`, where `None` fills with padding.
fn storms(ctx: &Ctx<'_>) -> Vec<(usize, usize, Option<usize>)> {
    let mut out = Vec::new();
    for (li, fi, format, list) in option_fields(ctx) {
        // A format with no single-byte option (NDP) has nothing to pad with.
        if pad_item(&format).is_some() {
            out.push((li, fi, None));
        }
        for (i, item) in list.items.iter().enumerate() {
            if !format.single_byte.contains(&item.kind) {
                out.push((li, fi, Some(i)));
            }
        }
    }
    out
}

/// The padding option for a format: NOP where there is one, else the first single-byte kind.
fn pad_item(format: &OptionFormat) -> Option<OptionItem> {
    let kind = if format.single_byte.contains(&1) {
        1
    } else {
        *format.single_byte.first()?
    };
    Some(OptionItem {
        kind,
        len: None,
        data: None,
    })
}

/// The longest list `make(n)` (plus up to 7 padding items) that still builds, searching n in
/// 1..=cap. Lists that can't be built have a length the header can't state. Padding makes
/// "builds" hold for every n up to the limit, so a binary search finds it.
fn longest(
    ctx: &Ctx<'_>,
    path: &str,
    pad: Option<&OptionItem>,
    cap: usize,
    make: impl Fn(usize) -> OptionList,
) -> Option<OptionList> {
    let fits = |n: usize| -> Option<OptionList> {
        let mut list = make(n);
        for _ in 0..8 {
            let mut pkt = ctx.pkt.clone();
            if ctx
                .reg
                .set(&mut pkt, path, Value::Options(list.clone()))
                .is_ok()
                && crate::mutate::wire_size(&pkt) <= crate::mutate::MAX_FRAME_LEN
                && ctx.reg.build(&pkt).is_ok()
            {
                return Some(list);
            }
            list.items.push(pad?.clone());
        }
        None
    };
    let (mut lo, mut hi) = (1usize, cap);
    let mut best = fits(1)?;
    while lo < hi {
        let mid = lo + (hi - lo).div_ceil(2);
        match fits(mid) {
            Some(list) => {
                best = list;
                lo = mid;
            }
            None => hi = mid - 1,
        }
    }
    Some(best)
}

fn option_storm(ctx: &Ctx<'_>) -> Vec<Draft> {
    let fields = option_fields(ctx);
    storms(ctx)
        .into_iter()
        .map(|(li, fi, index)| {
            let path = ctx.field_path(li, fi);
            let (_, _, format, list) = fields
                .iter()
                .find(|(l, f, _, _)| (*l, *f) == (li, fi))
                .expect("storms come from option_fields");
            let pad = pad_item(format);
            let storm = match index {
                None => longest(ctx, &path, pad.as_ref(), 2048, |n| OptionList {
                    items: vec![
                        pad.clone().unwrap_or(OptionItem {
                            kind: 1,
                            len: None,
                            data: None
                        });
                        n
                    ],
                    pad: Hex::default(),
                }),
                Some(i) => longest(ctx, &path, pad.as_ref(), 1024, |n| {
                    let mut l = list.clone();
                    for _ in 1..n {
                        l.items.insert(i + 1, l.items[i].clone());
                    }
                    l
                }),
            };
            match storm {
                Some(storm) => {
                    let reason = match index {
                        None => format!(
                            "{} padding options, as many as the header can hold",
                            storm.items.len()
                        ),
                        Some(i) => format!(
                            "option {i} (kind {}) repeated to fill the header",
                            list.items[i].kind
                        ),
                    };
                    one(vec![op(
                        Op::Set {
                            path,
                            value: Value::Options(storm),
                        },
                        reason,
                    )])
                }
                // Nothing fits: keep the slot so the count holds, and let it render unchanged.
                None => one(vec![op(
                    Op::Set {
                        path,
                        value: Value::Options(list.clone()),
                    },
                    "no storm fits this header; sent unchanged",
                )]),
            }
        })
        .collect()
}

fn tlv_len_lies(ctx: &Ctx<'_>) -> Vec<Draft> {
    let mut out = Vec::new();
    for (li, fi, format, list) in option_fields(ctx) {
        let path = ctx.field_path(li, fi);
        for (index, item) in list.items.iter().enumerate() {
            let Some(data) = &item.data else { continue };
            // The length this option carries now. A lie has to differ from it.
            let current = item.len.or_else(|| format.len_for(data.0.len()));
            let mut lens: Vec<(u8, String)> = Vec::new();
            let mut add = |len: u8, reason: String| {
                if Some(len) != current && lens.iter().all(|(l, _)| *l != len) {
                    lens.push((len, reason));
                }
            };
            for len in [0u8, 1] {
                add(
                    len,
                    if format.data_len(len).is_none() {
                        format!("a length of {len}, too short to cover itself")
                    } else {
                        format!("a length of {len}, the shortest that covers itself")
                    },
                );
            }
            if let Some(c) = current {
                add(c.wrapping_sub(1), format!("one less than the current {c}"));
                add(c.wrapping_add(1), format!("one more than the current {c}"));
            }
            add(255, "the largest length byte".into());
            for (len, reason) in lens {
                out.push(one(vec![op(
                    Op::SetOption {
                        path: path.clone(),
                        index,
                        kind: None,
                        len: Some(len),
                        data: None,
                    },
                    reason,
                )]));
            }
        }
    }
    out
}

const DEPTHS: [usize; 4] = [2, 8, 33, 64];

/// Layers whose own dispatch table can name them again. A fragment is left out: copies of it
/// would make every inner copy a fragment too, with lengths no one can compute.
fn nesting_layers(ctx: &Ctx<'_>) -> Vec<usize> {
    ctx.pkt
        .layers
        .iter()
        .enumerate()
        .filter(|(_, l)| {
            let Some(d) = ctx.reg.get(&l.kind).and_then(|d| d.next.as_ref()) else {
                return false;
            };
            let nonzero = |f: &String| {
                l.fields
                    .iter()
                    .any(|x| &x.name == f && x.value.as_uint().is_some_and(|v| v != 0))
            };
            let fragment = d.require_zero.iter().any(nonzero)
                || matches!(&d.partial, crate::desc::Partial::WhenNonzero(fs) if fs.iter().any(nonzero));
            l.kind != RAW_LAYER && !fragment && d.table.iter().any(|e| e.layer == l.kind)
        })
        .map(|(i, _)| i)
        .collect()
}

fn chain_depth(ctx: &Ctx<'_>) -> Vec<Draft> {
    let mut out = Vec::new();
    for li in nesting_layers(ctx) {
        let path = ctx.pkt.layer_path(li);
        for depth in DEPTHS {
            out.push(one(vec![op(
                Op::Repeat {
                    path: path.clone(),
                    times: depth,
                    index: None,
                },
                format!("{path} nested {depth} deep"),
            )]));
        }
    }
    out
}

const EXT_CHAINS: [(&str, &[&str]); 6] = [
    ("hop-by-hop not first", &["ipv6_dst", "ipv6_hop"]),
    ("hop-by-hop twice", &["ipv6_hop", "ipv6_hop"]),
    (
        "hop-by-hop after a fragment header",
        &["ipv6_frag", "ipv6_hop"],
    ),
    ("two routing headers", &["ipv6_route", "ipv6_route"]),
    (
        "destination options three times",
        &["ipv6_dst", "ipv6_dst", "ipv6_dst"],
    ),
    (
        "the full recommended order",
        &[
            "ipv6_hop",
            "ipv6_dst",
            "ipv6_route",
            "ipv6_frag",
            "ipv6_dst",
        ],
    ),
];

/// The first `ipv6` layer, if it has something after it.
fn ext_anchor(ctx: &Ctx<'_>) -> Option<usize> {
    ctx.pkt
        .layers
        .iter()
        .position(|l| l.kind == "ipv6")
        .filter(|&i| i + 1 < ctx.pkt.layers.len())
}

/// A minimal extension header of `kind`: eight bytes, PadN where it takes options, routing type
/// 253 (RFC 3692 experimental) with no segments left.
fn ext_header(reg: &Registry, kind: &str) -> Option<Layer> {
    let bytes: [u8; 8] = match kind {
        "ipv6_hop" | "ipv6_dst" => [0, 0, 1, 4, 0, 0, 0, 0],
        "ipv6_route" => [0, 0, 253, 0, 0, 0, 0, 0],
        _ => [0, 0, 0, 0, 0x57, 0x49, 0x52, 0x45],
    };
    layer_from_bytes(reg, kind, &bytes)
}

fn ext_chain(ctx: &Ctx<'_>) -> Vec<Draft> {
    let Some(anchor) = ext_anchor(ctx) else {
        return Vec::new();
    };
    let after = ctx.pkt.layer_path(anchor);
    EXT_CHAINS
        .iter()
        .filter_map(|(name, kinds)| {
            // Splicing each right after the IPv6 header, last first, leaves them in order. A
            // chain with a header this registry doesn't have is left out.
            kinds
                .iter()
                .rev()
                .map(|k| {
                    Some(op(
                        Op::Splice {
                            after: after.clone(),
                            layer: ext_header(ctx.reg, k)?,
                        },
                        format!("{name}: insert {k}"),
                    ))
                })
                .collect::<Option<Vec<_>>>()
                .map(one)
        })
        .collect()
}

/// One fragment: its start and length in 8-byte units of the payload (`None`: to the end),
/// its more-fragments flag, and whether its first byte is flipped.
type FragSpec = (usize, Option<usize>, bool, bool);

/// Each split, by name. A start past the real payload (the 65,535-byte case) takes its bytes from
/// offset 8: only the offset matters there.
const FRAG_SPLITS: [(&str, &[FragSpec]); 5] = [
    (
        "tiny first fragment (RFC 1858)",
        &[(0, Some(1), true, false), (1, None, false, false)],
    ),
    (
        "overlapping fragments that disagree",
        &[(0, Some(2), true, false), (1, None, false, true)],
    ),
    (
        "last fragment first",
        &[(1, None, false, false), (0, Some(1), true, false)],
    ),
    (
        "first fragment twice, with different bytes",
        &[
            (0, Some(1), true, false),
            (0, Some(1), true, true),
            (1, None, false, false),
        ],
    ),
    (
        "a fragment ending past 65,535 bytes",
        &[(0, Some(1), true, false), (8191, Some(2), false, false)],
    ),
];

/// The last Per-Fragment header of an IPv6 packet, which the Fragment header must follow
/// (RFC 8200 section 4.5): up to and including the Routing header if one is present, otherwise
/// the Hop-by-Hop Options header if it immediately follows the IPv6 header, otherwise the IPv6
/// header itself. Destination Options before a Routing header are per-fragment; those after a
/// Routing header are not.
fn ipv6_per_fragment_end(pkt: &Packet, li: usize) -> usize {
    let mut route = None;
    let mut j = li + 1;
    while let Some(l) = pkt.layers.get(j) {
        match l.kind.as_str() {
            "ipv6_hop" | "ipv6_dst" => {}
            "ipv6_route" => route = Some(j),
            _ => break,
        }
        j += 1;
    }
    if let Some(route) = route {
        return route;
    }
    let mut anchor = li;
    while pkt
        .layers
        .get(anchor + 1)
        .is_some_and(|l| l.kind == "ipv6_hop")
    {
        anchor += 1;
    }
    anchor
}

/// `(IP layer, anchor, payload bytes after the anchor)` for the first `ipv4` and the first
/// `ipv6` layer with at least 24 bytes to split. For IPv6 the anchor is the last layer of the
/// Per-Fragment headers, which the fragment header goes after. For IPv4 it is the IPv4 header.
fn frag_targets(ctx: &Ctx<'_>) -> Vec<(usize, usize, usize)> {
    let Ok(frame) = ctx.reg.build(ctx.pkt) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for kind in ["ipv4", "ipv6"] {
        let Some(li) = ctx.pkt.layers.iter().position(|l| l.kind == kind) else {
            continue;
        };
        let mut anchor = li;
        if kind == "ipv6" {
            if ext_header(ctx.reg, "ipv6_frag").is_none() {
                continue;
            }
            anchor = ipv6_per_fragment_end(ctx.pkt, li);
        }
        let header: usize = ctx.pkt.layers[..=anchor]
            .iter()
            .flat_map(|l| &l.fields)
            .map(|f| f.bit_len as usize)
            .sum::<usize>()
            / 8;
        let trailers: usize = ctx.pkt.layers[..=anchor]
            .iter()
            .map(|l| l.trailer.as_ref().map_or(0, |t| t.0.len()))
            .sum();
        let payload = frame.len().saturating_sub(header + trailers);
        if payload >= 24 {
            out.push((li, anchor, payload));
        }
    }
    out
}

fn frag_overlap(ctx: &Ctx<'_>, rng: &mut Rng) -> Vec<Draft> {
    let mut out = Vec::new();
    for (li, anchor, payload) in frag_targets(ctx) {
        let v6 = ctx.pkt.layers[li].kind == "ipv6";
        // `frag_targets` leaves IPv6 out when the registry has no fragment header.
        let frag_header = if v6 {
            ext_header(ctx.reg, "ipv6_frag")
        } else {
            None
        };
        let id = rng.next();
        // The new IPv6 fragment header is addressed by its index among the packet's fragment
        // headers.
        let after = ctx.pkt.layer_path(anchor);
        let nth = ctx.pkt.layers[..=anchor]
            .iter()
            .filter(|l| l.kind == "ipv6_frag")
            .count();
        let frag = if v6 {
            format!("ipv6_frag[{nth}]")
        } else {
            ctx.pkt.layer_path(li)
        };
        let (more_field, id_field, id_value) = if v6 {
            ("m", "ident", id & 0xffff_ffff)
        } else {
            ("mf", "id", id & 0xffff)
        };
        for (name, frags) in FRAG_SPLITS {
            let mut steps = Vec::new();
            for (n, &(start, units, more, flip)) in frags.iter().enumerate() {
                let from = if start * 8 < payload { start * 8 } else { 8 };
                let len = units.map_or(payload - from, |u| (u * 8).min(payload - from));
                let mut ops = Vec::new();
                if let Some(layer) = &frag_header {
                    ops.push(op(
                        Op::Splice {
                            after: after.clone(),
                            layer: layer.clone(),
                        },
                        "add a fragment header",
                    ));
                }
                ops.push(op(
                    Op::Slice {
                        path: frag.clone(),
                        start: from,
                        len,
                    },
                    format!("{name}: payload bytes {from}..{}", from + len),
                ));
                let set = |field: &str, v: u64, reason: &str| {
                    op(
                        Op::Set {
                            path: format!("{frag}.{field}"),
                            value: Value::Uint(v),
                        },
                        reason,
                    )
                };
                ops.push(set("frag_offset", start as u64, "offset in 8-byte units"));
                ops.push(set(more_field, u64::from(more), "more fragments flag"));
                ops.push(set(
                    id_field,
                    id_value,
                    "one identification for every fragment",
                ));
                if !v6 {
                    ops.push(set("df", 0, "a fragment can't say don't-fragment"));
                }
                if flip {
                    ops.push(op(
                        Op::FlipBits {
                            path: "raw.data".into(),
                            mask: 0xff,
                            at: Some(0),
                        },
                        "different bytes where this fragment overlaps another",
                    ));
                }
                steps.push((ops, if n == 0 { 0 } else { 1000 }));
            }
            out.push(steps);
        }
    }
    out
}
