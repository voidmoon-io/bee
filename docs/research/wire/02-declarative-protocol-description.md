# Wire prior art 02: Declarative and DSL-based protocol description systems

_Research snapshot: 2026-12-17. Sources were read directly from primary documentation and repositories. Where Peach's official documentation site had moved or returned 404, Mozilla's Peach v2.7 fork and public Peach Pit XML files were used as primary artifacts._

## Summary

- **The strongest precedent for Wire's parsing side is Wireshark epan, not a schema DSL.** Wireshark's `proto_tree` is an addressable, filter-named field tree (`ip.src`, `ip.len`, ...), malformed conditions are represented as expert items with a group and severity, `proto_tree_add_checksum()` has first-class "good/bad/unverified/generated" checksum states, and heuristic dissectors plus reassembly tables handle ambiguity and streams. But all of that is imperative C: Wireshark does not build packets, and its generated dissector paths (ASN.1, `idl2wrs`, Lua, WSGD) are parse-only too. ([README.dissector](https://gitlab.com/wireshark/wireshark/-/raw/master/doc/README.dissector), [WSDG expert info](https://www.wireshark.org/docs/wsdg_html_chunked/ChDissectExpertInfo.html), [proto.h](https://gitlab.com/wireshark/wireshark/-/raw/master/epan/proto.h))
- **Kaitai Struct is the most mature pure declarative binary layout DSL, but serialization is new, partial, and strict.** Serialization arrived in v0.11 and is implemented only for Java and Python; it requires `--read-write --no-auto-read`, uses fixed-length streams, makes callers calculate sizes manually, and `_check()` deliberately rejects inconsistent objects rather than allowing a "valid except for one lie" object. ([serialization guide](https://doc.kaitai.io/serialization.html), [maintainer comment on stale FAQ](https://github.com/kaitai-io/kaitai_struct/issues/1271#issuecomment-3913551633))
- **Spicy and BinPAC are parser generators with no serializer.** Spicy is the richer model: `&requires` constraints, `%error` hooks, optional error recovery with synchronization/trial points, built-in sink reassembly, bitfields, and incremental parsing. Spicy aborts parsing by default on the first error; it does not generate bytes. ([Spicy parsing docs](https://docs.zeek.org/projects/spicy/en/latest/programming/parsing.html), [BinPAC README](https://github.com/zeek/binpac))
- **Generation-first tools make "ignore/pin computed fields" easy and parsing easy to neglect.** Boofuzz/Sulley build message trees and bind `Size`/`Checksum` blocks to named blocks, and Boofuzz's `Checksum` is fuzzable by default, so wrong checksums are a normal mutation. Peach Pit XML has `<Relation type="size">` and `<Fixup>` (checksum/HMAC/sequence increment) that compute during generation, but Peach is not a field-tree parser/dissector pair. Neither gives Wire a lossless parse tree with typed anomalies. ([boofuzz protocol definition](https://boofuzz.readthedocs.io/en/stable/user/protocol-definition.html), [Peach sample pits](https://github.com/brad-anton/dot1x-peachpits))
- **Bidirectional declarative systems expose the exact tension Wire must resolve.** DFDL has both parser and (optional) unparser plus `inputValueCalc` (parse-time hidden computed field) and `outputValueCalc` (unparse-time computed field that *ignores* any value supplied in the infoset); it can express computed length/count fields, but not "pin the wrong value" without schema-level tricks. RecordFlux declares `Size`, `First`, and `Checksum` aspects and generates both parsers and message generators, but leaves checksum algorithms to external code. ([DFDL spec](https://daffodil.apache.org/docs/dfdl/), [DFDL best practices](https://daffodil.apache.org/dfdl-best-practices/), [RecordFlux language reference](https://github.com/AdaCore/recordflux/blob/main/doc/language_reference/language_reference.rst))
- **P4 and protobuf IDLs show why header/schema languages are not enough.** P4 headers are fixed bit-layout structs (plus `varbit`, stacks, unions), the parser is a state machine using `extract`/`verify`, and the deparser is a `control` block calling `emit`; length/checksum consistency is programmer logic, not a declared relation. Protobuf IDL generates strict typed parsers/serializers for one canonical TLV encoding, not tolerant trees or arbitrary malformed layouts. ([P4-16 spec](https://p4lang.github.io/p4-spec/docs/P4-16-v1.2.0.html), [protobuf encoding](https://protobuf.dev/programming-guides/encoding/))
- **010 Editor templates are scripts, not schemas.** A template is an imperative C-like program executed top-to-bottom that maps variables to file byte ranges; variables are editable, and custom `read=`/`write=` functions convert to/from display strings. That gives in-editor editability, but no protocol anomaly model, no standalone serializer, and arbitrary imperative/external code in templates. ([010 templates](https://www.sweetscape.com/010editor/manual/IntroTemplates.htm), [template variables](https://www.sweetscape.com/010editor/manual/TemplateVariables.htm), [custom variables](https://www.sweetscape.com/010editor/manual/CustomVariables.htm))
- **LangSec gives the design constraints the prior art keeps violating.** Full recognition before processing, no shotgun parsing, and explicit attention to parser differentials argue for one declarative source of truth that generates both the dissector and the builder, rejects ambiguous/unbounded grammars, and never lets the parse and build interpretations drift. Hammer is the bit-oriented parser-combinator toolkit from that community, but it parses only; MCHammer adds a generated unparser elsewhere. ([LangSec](https://langsec.org/), ["Curing the Vulnerable Parser"](https://langsec.org/papers/curing-the-vulnerable-parser.pdf), ["The Seven Turrets of Babel"](http://langsec.org/papers/langsec-cwes-secdev2016.pdf))
- **For Wire's declarative layer, computed fields should be a bidirectional, dependency-ordered declaration with explicit pinning.** None of the surveyed systems cleanly supports: parse-side verification that records a typed anomaly without aborting, build-side auto-fill, and a per-case override that keeps the wrong value while everything else stays valid. That combination should be designed into the schema semantics rather than bolted on as fixups or expressions.

## Detailed findings

### 1. Wireshark epan dissector architecture

#### Architecture and field tree

Wireshark dissectors are C functions (`dissect_PROTOABBREV(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree)`), built in or loaded as plugins, that decode one layer and hand payload to the next dissector. The `tvbuff` is an opaque, bounds-checked view of packet bytes; the `proto_tree` is an N-way tree of `proto_node`s. Every displayed/filterable field must be registered at startup as an `hf` field with a type (`FT_UINT16`, `FT_IPv4`, `FT_BYTES`, ...), display base, optional value strings/bitmask, and a filter abbreviation that "must start with the filter name of the parent protocol followed by a period", e.g. `ip.src`, with further sub-levels allowed. Fields also carry a descriptive blurb; subtree handles (`ett_*`) organize branches. ([README.dissector](https://gitlab.com/wireshark/wireshark/-/raw/master/doc/README.dissector))

That gives Wireshark what Wire wants structurally: one addressable tree, stable dotted paths, typed raw/interpreted values, and bit-level fields via bitmask/bit accessors (`tvb_get_bits*`, `proto_tree_add_bits_item` style APIs). ([README.dissector](https://gitlab.com/wireshark/wireshark/-/raw/master/doc/README.dissector))

#### Malformed input as expert info, not parse failure

Wireshark's model is tolerant extraction: if a fetch runs past the end of a `tvbuff`, the dissector gets an exception rather than reading garbage, and `proto_tree_add_item_ret_*()` reports an expert-info error when a value cannot be decoded. Expert items are registered separately with a display-filter name, a group (`PI_SEQUENCE`, `PI_CHECKSUM`, ...), and a severity (`comment`, `chat`, `note`, `warn`, `error`), then attached to a tree item with `expert_add_info()`. ([README.dissector](https://gitlab.com/wireshark/wireshark/-/raw/master/doc/README.dissector), [WSDG §9.3](https://www.wireshark.org/docs/wsdg_html_chunked/ChDissectExpertInfo.html))

Checksums get special treatment: `proto_tree_add_checksum()` standardizes adding a checksum field along with a status field and expert info depending on whether the computed value matches; `proto.h` defines statuses `PROTO_CHECKSUM_E_BAD`, `E_GOOD`, `E_UNVERIFIED`, `E_NOT_PRESENT`, `E_ILLEGAL` and flags including `PROTO_CHECKSUM_VERIFY`, `PROTO_CHECKSUM_GENERATED`, `PROTO_CHECKSUM_IN_CKSUM`, and `PROTO_CHECKSUM_ZERO`. This is the closest prior art to "computed field with interpreted status + anomaly flag", but it is a per-dissector C API for parsing only; there is no packet serializer in epan. ([proto.h](https://gitlab.com/wireshark/wireshark/-/raw/master/epan/proto.h), [README.dissector §proto_tree_add_checksum](https://gitlab.com/wireshark/wireshark/-/raw/master/doc/README.dissector))

Subtree/field lengths can be set after dissection (`proto_item_set_len()`), which is how Wireshark represents variable-length containers whose end is only known late. ([README.dissector](https://gitlab.com/wireshark/wireshark/-/raw/master/doc/README.dissector))

#### Heuristic dissectors and reassembly

Heuristic dissectors (HDs) are tried when no port/protocol-table dissector is registered, or before normal dissectors if a preference enables it. An HD inspects initial bytes and returns true/false; the docs explicitly say the heuristic is "**not** 100% bullet proof", and it must not throw an exception before returning false. Once a conversation is matched, Wireshark records the dissector for subsequent packets. This is a useful warning for Wire: byte-pattern heuristics are ambiguous by nature, so heuristic selection should be advisory and should never silently rewrite build interpretation. ([README.heuristic](https://gitlab.com/wireshark/wireshark/-/raw/master/doc/README.heuristic))

Reassembly is explicit per protocol: UDP fragments use `fragment_add_seq_check()` + `process_reassembled_data()` with a `reassembly_table` keyed by chosen fields (addresses/ports), and TCP PDUs use `tcp_dissect_pdus()` with a callback that returns PDU length. The standard fragment metadata includes fields for fragment overlap, conflicting overlap, multiple tails, too-long fragment, defragmentation error, reassembled-in frame, and reassembled length. ([WSDG §9.5](https://www.wireshark.org/docs/wsdg_html_chunked/ChDissectReassemble.html))

#### Declarative/generated front ends

- **ASN.1 (`asn2wrs`)**: takes four inputs (ASN.1 specification, `.cnf` conformance file, two template files) and generates a C dissector; the ASN.1 may need hand-massaging, and conformance files contain directives like `#.FN_BODY`, `#.PDU`, `#.REGISTER`. Output is parse-only. ([WSDG ch. 17](https://www.wireshark.org/docs/wsdg_html_chunked/CreatingAsn1Dissectors.html), [ASN.1 requirements](https://www.wireshark.org/docs/wsdg_html_chunked/Asn1DissectorRequirements.html))
- **CORBA IDL (`idl2wrs`)**: takes IDL, parses it with `omniidl`, and generates C that calls GIOP `get_CDR_xxx` decoders; parse-only. ([WSDG §9.8](https://www.wireshark.org/docs/wsdg_html_chunked/ChDissectIdl2wrs.html))
- **Lua**: `Proto`, `ProtoField`, `Dissector`, `DissectorTable` APIs let scripts register fields and dissectors, attach by dissector table, and act as heuristic or post-dissectors; field values go into the same `proto_tree`. Parse-only. ([Lua Proto API](https://www.wireshark.org/docs/wsdg_html_chunked/lua_module_Proto.html), [Lua dissector example](https://www.wireshark.org/docs/wsdg_html_chunked/wslua_dissector_example.html))
- **WSGD (Wireshark Generic Dissector)**: a C-like description file plus `.wsgd` metadata declares protocol names, parent dissector/port values, optional `PARENT_HEURISTIC`/`HEURISTIC_FUNCTION`, message header/total length expressions, switches, structs, arrays, enums, bitfields, transform/display/constraint specifications (`{min=...:max=...}` renders `ERROR` text), and sub-dissectors. It builds Wireshark trees without C, but it too is parse/display-only and its "errors" are display strings, not typed anomalies. ([WSGD format description](http://wsgd.free.fr/fdesc_format.html), [WSGD file description](http://wsgd.free.fr/wsgd_format.html))

**Takeaway for Wire**: Wireshark validates that a path-addressable tree with explicit field registration, bit fields, expert anomaly flags, standard checksum status, heuristic hooks, and reassembly is the right *shape*. It also shows the cost of not having a single declarative schema: every protocol is hand-written C, generated dissectors are parse-only, and there is no builder with computed-field symmetry.

### 2. Kaitai Struct

Kaitai Struct is a YAML-based DSL (`.ksy`) compiled to parser classes in many target languages. The user guide covers fixed/variable fields, `size` expressions referencing earlier fields, `contents` magic checks, `valid` constraints (`eq`, `min`, `max`, `any-of`, `expr`), conditionals, switch-on, repetitions (`eos`, `expr`, `until`), lazy positional `instances`, value instances, bit-sized integers (`bX`, bit-endianness), params, and opaque external types. Expressions can read earlier siblings and `_parent`/`_root`. ([Kaitai user guide](https://doc.kaitai.io/user_guide.html))

Parsing is strict: a `contents` mismatch throws and stops early, a `valid` failure raises a validation error and halts parsing, and end-of-stream during reads throws rather than producing a partial anomaly tree. ([Kaitai user guide §4.3–4.4, §4.11](https://doc.kaitai.io/user_guide.html))

**Serialization status (as of v0.11, 2025-09-07)**: Kaitai added read-write code generation for **Java and Python only**, enabled by `kaitai-struct-compiler --read-write --no-auto-read`. The generated classes get `_read()`, `_check()`, and `_write(io)`. `_check()` performs pure, stream-independent consistency checks and throws `ConsistencyError` on inconsistent field lengths, wrong `_parent`/`_root`, invalid `contents`/`valid` fields, etc.; some checks (those involving `_io` or end-of-stream) are deferred into `_write()`. ([Kaitai serialization guide](https://doc.kaitai.io/serialization.html))

Key limitations for Wire's design:

- **Fixed-length output streams**: the stream cannot resize after creation, so callers must compute output size up front; the guide says you "often need to calculate sizes 'manually'". Declared length fields are not auto-filled from the fields they describe; you set both length and body, and `_check()`/`_write()` verify consistency. ([Kaitai serialization guide §Lengths and offsets](https://doc.kaitai.io/serialization.html))
- **Derived values are read-only**: value instances have no setters; they are cached, and after mutating inputs you must call `_invalidate{Inst}` or you read stale derived values. Parse instances do have setters and an enable/disable switch (`set{Inst}_Enabled`, useful for overlapping union members/lookaheads). ([Kaitai serialization guide §Value instances, Parse instances](https://doc.kaitai.io/serialization.html))
- **Fields with `contents`/`valid` must be set explicitly even when there is only one valid value**; `_check()` validates them. So producing a deliberately wrong magic through the normal read-write API is fought by design. ([Kaitai serialization guide §Fixed contents and validated fields](https://doc.kaitai.io/serialization.html))
- **Java enum serialization cannot represent undefined values** (maps to `null` and throws); Python can. ([Kaitai serialization guide §Enums](https://doc.kaitai.io/serialization.html))
- The FAQ still claimed read-only "plans to support writing"; a maintainer confirmed in Feb 2026 that the FAQ is outdated and the Serialization Guide is current. ([issue #1271](https://github.com/kaitai-io/kaitai_struct/issues/1271#issuecomment-3913551633))

**Takeaway for Wire**: `.ksy` is excellent precedent for declarative layout + expression language + bitfields + subtypes. It is a poor fit for Wire's required "malformed is data, not an exception" and "pin one computed field wrong" semantics. It checks constraints and aborts/throws; it cannot automatically derive declared lengths on write; and its fixed-length stream forces callers to pre-compute sizes.

### 3. Zeek Spicy and BinPAC

#### Spicy

Spicy is a parser-generator DSL for network protocols and file formats that compiles grammars into C++ parsers with incremental stream parsing and Zeek analyzer integration. A grammar declares `unit` types with ordered fields, anonymous literals, regex tokens, vectors, bitfields, `&size`, `&until`, `&while`, `&convert` type conversion, `&requires` conditions, hooks (`%init`, `%done`, field/container hooks), and parameters. ([Spicy docs](https://docs.zeek.org/projects/spicy/en/latest/), [Spicy parsing](https://docs.zeek.org/projects/spicy/en/latest/programming/parsing.html))

Malformed handling is error-based but more flexible than Kaitai: by default any runtime/parse error aborts parsing immediately; `%error` hooks can intercept parsing errors, and since 1.12 per-field `%error` handlers exist. Optional grammar-directed error recovery uses `&synchronize` points in two phases ("synchronization mode" to find candidate resume bytes, "trial mode" to verify a few fields parse). Sinks support reassembly/defragmentation in a virtual sequence space by writing chunks with positions; connected units receive in-order data. ([Spicy parsing §Error Handling, §Error Recovery, §Reassembly](https://docs.zeek.org/projects/spicy/en/latest/programming/parsing.html))

Spicy is a parser generator: the documentation describes grammars → parsers for host applications, not byte construction/serialization; no write/emit counterpart exists in the parsing/language docs. ([Spicy docs](https://docs.zeek.org/projects/spicy/en/latest/))

#### BinPAC

BinPAC is the older "yacc for protocols" language: analyzers with connections, `type` definitions that are `record`, `case`, array, or primitive types, `flow`/`flowunit` for incremental stream reassembly (or datagram mode), and C++ parser generation. The repo README notes BinPAC was merged into Zeek 8.1 and the standalone repo is archived for history. Like Spicy, it describes and generates parsers, not emitters. ([BinPAC README](https://github.com/zeek/binpac))

**Takeaway for Wire**: Spicy is the best prior art for controlled error recovery and constraints in a declarative grammar, and for stream reassembly hooks. Its default abort-on-error and parser-only scope are exactly what Wire departs from. If Wire ever declares stream/reassembly behavior for TCP/QUIC/TLS records, Spicy's sink/synchronization concepts are worth borrowing, while keeping anomaly flags non-fatal.

### 4. 010 Editor binary templates

010 Editor templates (`.bt`) look like C but execute as an interpreter top-to-bottom over the current file: each variable declaration is mapped to a range of bytes in the file and shown in the Template Results panel, where it can be edited. Structs/unions, bitfields, arrays, loops/conditionals, functions, and on-demand structures exist. ([010 Editor manual: Templates](https://www.sweetscape.com/010editor/manual/IntroTemplates.htm), [Template Variables](https://www.sweetscape.com/010editor/manual/TemplateVariables.htm))

Custom variables can attach `read=<function>` and optional `write=<function>` converters: the read function formats the variable value as a string for display; the write function parses an edited string back into the variable. Inline expressions are supported (`<read=Str(...), write=(this = ...)>`). Template syntax is non-ANSI: no pointers (`*`), no `goto`, no multi-dimensional arrays, `#if` and macro `#define` unsupported; external DLL functions can be called from templates. ([Custom Variables](https://www.sweetscape.com/010editor/manual/CustomVariables.htm), [Limitations](https://www.sweetscape.com/010editor/manual/TemplateLimitations.htm))

**Takeaway for Wire**: 010 templates prove that byte-mapped variables plus bidirectional read/write conversions are useful for interactive editing, but they are an imperative editor feature, not a protocol schema or a fuzzing grammar. There is no typed anomaly model, no declarative computed-field dependency graph, and templates may run arbitrary C-like logic/external DLL code — an unacceptable trust boundary for agent-authored protocol definitions.

### 5. Peach Pit XML data models

Peach uses XML "pits". Mozilla's Peach (a fork of Peach v2.7) describes a data-model pit as "an XML description of a specification and is required to parse any kind of input into an in-memory XML tree. Peach then uses that tree to generate fuzzed output." ([MozillaSecurity/peach README](https://github.com/MozillaSecurity/peach))

Public Peach pits show the data-model primitives and relations:

- `EapTlv.xml` declares a `<DataModel>` whose `<Number name="EAP-TLV-Length" size="16" ...>` has a child `<Relation type="size" of="EAP-TLV-Value" />`, followed by a `<Block name="EAP-TLV-Value"/>`. ([EapTlv.xml](https://github.com/brad-anton/dot1x-peachpits/blob/master/EapTlv.xml))
- `Radius.xml` uses `<Relation type="size" of="RADIUS-Message" />`, `<Fixup class="SequenceIncrementFixup"/>`, and an HMAC `<Fixup>` attached to a placeholder `Blob` with parameters `ref`, `Key`, and `Hash`. ([Radius.xml](https://github.com/brad-anton/dot1x-peachpits/blob/master/Radius.xml))
- `Tls.xml` uses many size relations for record/extension/cipher-suite/compression/extension lists. ([Tls.xml](https://github.com/brad-anton/dot1x-peachpits/blob/master/Tls.xml))

Relations and fixups are generation-side computations attached to model nodes: the length field gets the target block's rendered size; checksum/HMAC fixups compute over a referenced block; sequence increments mutate a field. Fixed `value=` attributes pin constants; encoding attributes like `token="true"` affect rendering. The Peach fuzzer XMLs bind data models into sessions for a target; the same README notes they "are complex and can be hackish at times". ([Peach pits README](https://github.com/brad-anton/dot1x-peachpits/blob/master/README.md), [Eap.xml](https://github.com/brad-anton/dot1x-peachpits/blob/master/Eap.xml))

**Takeaway for Wire**: Peach is the closest prior art for declarative generation-side size/checksum fixups and for a data model that spans parse-input and generate-output. But Peach relations/fixups are one-directional generation hooks; there is no independent build/parse pair with a typed anomaly tree, and correctness depends on custom fixup classes and expression semantics. The separately-checked parser/builder pair in Wire should make fixup-like relations symmetric and verifiable in both directions.

### 6. Boofuzz / Sulley block primitives

Boofuzz (successor to Sulley) defines a protocol as a `Request` containing `Block`s of primitives. Blocks and primitives have names, dependencies (`dep`, `dep_value`, `dep_values`), encoders, and mutation generators; `FuzzableBlock`/`Fuzzable` can be subclassed to add new behavior. Primitives include `Static`, `Delim`, `String`, `Bytes`, `BitField`/`Byte`/`Word`/`DWord`/`QWord`, `Group`, `RandomData`, `FromFile`, and `Mirror`. ([Boofuzz protocol definition](https://boofuzz.readthedocs.io/en/stable/user/protocol-definition.html))

Computed relations are blocks bound by name:

- `Checksum(name, block_name, algorithm=...)` binds to a named block; algorithms include `crc32`, `crc32c`, `adler32`, `md5`, `sha1`, `ipv4`, `udp`, or a custom callable; the checksum field renders as zeros while computing. Crucially, `fuzzable` defaults to true, so mutations can deliberately put a wrong checksum next to otherwise valid data. ([Boofuzz Checksum](https://boofuzz.readthedocs.io/en/stable/user/protocol-definition.html))
- `Size(name, block_name, offset, length, endian, output_format, inclusive, signed, math)` computes a size field from a target block; `Repeat` repeats a block over a range; `Aligned` pads. ([Boofuzz protocol definition](https://boofuzz.readthedocs.io/en/stable/user/protocol-definition.html))
- `qualified_name` gives a dot-delimited path (`request.block.node`) and `context_path` describes the path in the tree; mutation values are per-element and can depend on the current default value. ([Boofuzz Fuzzable](https://boofuzz.readthedocs.io/en/stable/user/protocol-definition.html))

Sulley is the legacy predecessor with the same core ideas: `request`, `block`, `checksum`, `repeat`, and `size` classes in `blocks.py`, and primitives with a `fuzzable` flag and mutation library in `primitives.py`. Boofuzz's README calls itself the fork and successor to Sulley; Sulley's README points users to Boofuzz for maintenance. ([Boofuzz README](https://github.com/jtpereyda/boofuzz), [Sulley README](https://github.com/OpenRCE/sulley), [Sulley blocks.py](https://github.com/OpenRCE/sulley/blob/master/sulley/blocks.py), [Sulley primitives.py](https://github.com/OpenRCE/sulley/blob/master/sulley/primitives.py))

**Takeaway for Wire**: Boofuzz/Sulley show the ergonomics of named block-bound computed fields and explicitly fuzzable checksums/lengths. They are builders/mutators only: no parser creates a field tree from bytes, no typed anomalies, no bit-offset indexing with stable paths, and computed relations are imperative block references rather than declarative expressions with parse-side checks.

### 7. Netzob protocol inference

Netzob is a Python library/CLI for protocol reverse engineering, modeling, traffic generation, and fuzzing. It separates protocol **vocabulary** (message format/fields) from protocol **grammar** (state machine); inference is passive and active using bioinformatics/grammatical inference algorithms; models can drive traffic generation as client/server/both and fuzz cases by mutation or generation. It imports PCAPs and can export models toward Wireshark/Scapy and Peach/Sulley. ([Netzob README](https://github.com/netzob/netzob))

**Takeaway for Wire**: Netzob is prior art for inferring schemas and state machines and for exporting to other tools, not for a declarative field tree with explicit parse/build semantics. For Wire, inference could be a producer of candidate layer definitions/Cases, but not the runtime schema format.

### 8. P4 header definitions

P4-16 headers are declared as ordered fixed-width bit fields (`bit<width>`), with `varbit<width>` for variable-tail headers (so headers are "fixed size" or "variable size"), plus fixed-size `header_stack` arrays and `header_union` alternatives. Headers are mutable runtime values with a validity bit; there is no padding/alignment inside a header. ([P4-16 spec §7.2](https://p4lang.github.io/p4-spec/docs/P4-16-v1.2.0.html))

Parsing is a state machine: parser states call `extract(header)` to fill fields from the packet, can `verify(expr, error)` to reject invalid input, and branch/loop over headers, stacks, and unions. Deparsing is the inverse but not a separate declarative language: a `control` block with a `packet_out` parameter calls `emit(header)`, which appends only valid headers (recursively for stacks/structs/unions). ([P4-16 spec §12, §15](https://p4lang.github.io/p4-spec/docs/P4-16-v1.2.0.html))

**Takeaway for Wire**: P4 headers are a clean bit-layout schema, and the parser/deparser split is a useful mental model, but P4 delegates all conditional structure to imperative parser states and all consistency (lengths, checksums) to program logic. Header fields can hold arbitrary values, so wrong checksums/lengths are easy to emit, but there is no declarative relation to verify on parse or auto-fill on build; `verify` rejects rather than attaching per-field anomalies. P4 also restricts headers/stacks in ways unsuitable for an open-ended agent protocol DSL (compile-time fixed stack sizes, no nested stacks, etc.). ([P4-16 spec §7.2, §12](https://p4lang.github.io/p4-spec/docs/P4-16-v1.2.0.html))

### 9. Protobuf-style IDLs

Protobuf's IDL defines messages; the wire format is a sequence of TLV-like records where each key encodes `(field_number << 3) | wire_type` (VARINT, I64, LEN, SGROUP, EGROUP, I32), and the schema is required to map field numbers to names/types on decode. Length-delimited fields (`LEN`) carry their own length bytes; varints have continuation bits. Generated serializers compute framing lengths and encode typed messages; generated parsers interpret valid wire data into typed messages. ([Protobuf encoding](https://protobuf.dev/programming-guides/encoding/))

**Takeaway for Wire**: Protobuf-style IDLs are build/parse schemas for one fixed wire encoding and typed valid messages; they do not describe arbitrary malformed byte layouts or a tolerant field tree, and they offer no declarative computed-field override. A `.proto`-like IDL is useful as prior art for field numbering/typing and schema evolution, not as Wire's layer format.

### 10. DFDL (Data Format Description Language)

DFDL is an XML Schema-based language for describing binary and text formats. A DFDL processor has a logical parser and a symmetric unparser; parsers are required, while unparsers are optional in the spec. The parser is recursively defined with "guided, but potentially unbounded look ahead".

Calculated value properties are the relevant prior art for computed fields:

- `dfdl:inputValueCalc` computes an element's value during parsing; the element "has no representation of its own in the data stream", and when unparsing no bytes are written for it. ([DFDL spec §17](https://daffodil.apache.org/docs/dfdl/))
- `dfdl:outputValueCalc` computes an element's value during unparsing; "the value for the element, if any, in the Infoset is ignored" and superseded in the unparser's augmented infoset (so it is auto-fill, not pin-to-wrong). ([DFDL spec §9.7, §17](https://daffodil.apache.org/docs/dfdl/))
- Both cannot be specified on the same element. Length/count computations can use expressions like `count(../arrayElement)` on hidden elements. ([DFDL spec §17 example](https://daffodil.apache.org/docs/dfdl/))

DFDL best practices discuss parse/unparse symmetry: if parse produces an infoset it should unparse successfully; an exception is a schema that tolerates malformed data by capturing it in explicit "reject elements", which "should fail to unparse" for debug/analysis. ([Daffodil best practices](https://daffodil.apache.org/dfdl-best-practices/))

**Takeaway for Wire**: DFDL is one of the few systems explicitly bidirectional with computed fields declared in the schema, and its `reject` elements are a precedent for representing malformed bytes in the parsed model. But its computed-field semantics are directional (`inputValueCalc` vs `outputValueCalc` cannot coexist on one element), unparse computation ignores infoset values (no pinning), parser lookahead is potentially unbounded, and checksum logic has to be expressed with generic expressions/functions rather than a first-class relation. Evaluating computed dependencies in Wire should be explicit and total rather than hidden in XPath-like expressions.

### 11. Hammer and LangSec

Hammer is a bit-oriented parser-combinator library (C with bindings) with multiple parsing backends: packrat, LL(k), GLR, LALR, and regex. Its README describes bit-oriented grammars that can include single-bit flags and multi-bit constructs spanning character boundaries; it is a parsing library, with no serializer/generator. ([Hammer README](https://github.com/UpstandingHackers/hammer), [LangSec tools](https://langsec.org/))

LangSec frames input handling as formal-language recognition. Key principles and evidence:

- "The only path to trustworthy software that takes untrusted inputs is treating all valid or expected inputs as a formal language, and the respective input-handling routines as a recognizer for that language"; recognition must be feasible and match the language's computation power. ([LangSec](https://langsec.org/))
- A recognizer "has the sole task of accepting or rejecting input: it enforces the rule of full recognition before processing." ([Curing the Vulnerable Parser](https://langsec.org/papers/curing-the-vulnerable-parser.pdf))
- "Shotgun parsing" is ad-hoc validation mixed with processing before full validation; the recommended design separates validation from application logic. ([Seven Turrets of Babel](http://langsec.org/papers/langsec-cwes-secdev2016.pdf))
- Parser differentials occur when two system components interpret the same input differently; the paper cites X.509 differentials between SSL libraries (different CN views), Android Master Key (Java vs C++ ZIP interpretation), and other cases. ([Seven Turrets of Babel](http://langsec.org/papers/langsec-cwes-secdev2016.pdf))
- LangSec's tool list also points to MCHammer, "a binary-capable parser and unparser generator ... Injection attacks ... are prevented by the unparser through automatic extraction and generation of an encoding." ([LangSec tools](https://langsec.org/))

**Takeaway for Wire**: The parser-differential literature is directly relevant to a tool that both dissects and builds the same protocol from one declarative definition: if parse and build are derived independently (or if a generator's length/checksum fixups diverge from a dissector's checks), Wire will manufacture the very differentials it is meant to find. The schema should define one recognition/layout semantics and derive both directions, with round-trip differential tests (parse→build→parse and build→parse→build) as a first-class schema check.

### 12. Adjacent bidirectional DSLs: RecordFlux and EverParse

**RecordFlux** is a formally specified message language that generates verifiable binary parsers, message generators, and protocol state machines. Its language reference models a message as a graph of fields linked by `then` clauses, with conditional next fields; field aspects include `First => expr` (bit location) and `Size => expr`; message aspects include `Byte_Order` and `Checksum => (...)`, where a checksum definition lists covered fields/field sizes/ranges and a `Valid_Checksum` boolean attribute on conditions marks where a checksum is checked during parsing or generated during serialization. The checksum calculation itself is not part of the spec; code based on the message spec supplies verification. Message field assignment (`Packet.Length := 42`) builds messages field-by-field, invalidating subsequent fields when fields are set out of order. ([RecordFlux README](https://github.com/AdaCore/recordflux), [RecordFlux language reference](https://github.com/AdaCore/recordflux/blob/main/doc/language_reference/language_reference.rst))

**EverParse** generates verified secure parsers/validators from DSLs: 3D is C-like format definitions with data dependencies (used for TLS/QUIC parsing); QuackyDucky targets RFC-style formats; EverCDDL accepts CDDL for CBOR and generates verified C or Rust data types, parsers, and serializers. The 3D docs list guarantees for generated validators (memory safety, arithmetic safety, double-fetch freedom, no writes, no heap allocation, functional correctness). ([EverParse README](https://github.com/project-everest/everparse), [3D manual](https://raw.githubusercontent.com/project-everest/everparse/master/doc/3d.rst))

**Takeaway for Wire**: RecordFlux is the closest prior art for declaring size/checksum aspects once and generating both parsers and message generators; its separation of "checksum coverage + where to check/generate" from "algorithm supplied by host code" maps well onto Wire's Auto/computed fields plus typed implementation hooks. EverParse shows the safety value of a restricted, verified DSL, though its focus is verified valid parsing rather than tolerant anomaly trees and deliberate malformed generation.

## Comparison table

Legend: **Parse** = turns bytes into a field/message tree; **Build** = turns a value/field tree into bytes; **Malformed-build** = can construct deliberately invalid/inconsistent output while preserving structure; **Computed-field relations** = declared sizes/checksums/lengths and override behavior; **Safety** = main safety/robustness posture for untrusted input or specs.

| System | Parse | Build | Malformed-build | Computed-field relations | Extensibility | Safety |
|---|---|---|---|---|---|---|
| **Wireshark epan** | Yes: `proto_tree` with filter-named `hf` fields, bit accessors, subtree lengths; tolerant extraction with expert exceptions/items | No: parse/display only; no serializer in epan | N/A (captures malformed inputs and flags them; can display fields from truncated/odd packets) | Checksum helper with good/bad/unverified/generated/illegal statuses and expert info; no auto-generation or pinning | C dissectors/plugins; Lua; WSGD; ASN.1 `asn2wrs`; `idl2wrs` | Mature C engine with `tvbuff` bounds checks and expert diagnostics; dissector bugs still possible; heuristic dissectors inherently ambiguous ([README.dissector](https://gitlab.com/wireshark/wireshark/-/raw/master/doc/README.dissector), [README.heuristic](https://gitlab.com/wireshark/wireshark/-/raw/master/doc/README.heuristic)) |
| **Kaitai Struct** | Yes: `.ksy` compiled parsers, strict EOF/validation errors, bitfields, expressions, instances | Partial: v0.11 Java/Python via `--read-write --no-auto-read`, `_check()` + `_write()`; fixed-length stream, manual sizes | Limited: `_check()` rejects inconsistent lengths/contents/valid fields; can set arbitrary field values but generated checks block many lies; no tolerant parse tree | Expressions derive sizes/conditions; serialization does not auto-fill declared lengths; value instances read-only/cached; parse instances can be settable/disabled; no checksum built-in | Types, enums, params, switch, opaque/external code; multi-language codegen | Generated typed code with runtime checks; abort/exception style rather than anomaly tree; generated code/runtime quality varies by target ([user guide](https://doc.kaitai.io/user_guide.html), [serialization](https://doc.kaitai.io/serialization.html)) |
| **Zeek Spicy** | Yes: compiled C++ parsers with units, vectors, bitfields, `&size`/`&until`, constraints, hooks, sinks/reassembly | No: parser generation/parsing only | N/A | `&size`/`&until`/`&requires` and hooks validate while parsing; no declarative generation-side compute/override | Rich grammar features; Zeek integration; host C++ API | Typed generated parser; default abort on runtime/parse error; optional `%error` + `&synchronize` recovery; bounded/bounds-checked parsing ([Spicy docs](https://docs.zeek.org/projects/spicy/en/latest/), [parsing](https://docs.zeek.org/projects/spicy/en/latest/programming/parsing.html)) |
| **BinPAC** | Yes: `.pac` analyzer types (`record`, `case`, arrays), `flowunit` stream parsing, generated C++ | No: parser generator only | N/A | Size/length fields expressed in grammar; no generation-side computed relations | Types/compositors/analyzers; legacy Zeek integration | Older parser-generator design; merged into Zeek 8.1; no anomaly tree ([BinPAC README](https://github.com/zeek/binpac)) |
| **010 Editor templates** | Yes: imperative template maps variables to bytes and shows results | In-editor edit of mapped variables and `write=` custom converters; not a standalone serializer API | Yes in principle: arbitrary C-like template logic can construct/rewrite bytes into the edited file; no semantic malformed model | Custom `read=`/`write=` converters and expressions; no declarative length/checksum dependency graph; no auto-vs-pin concept | C-like structs/unions/bitfields/functions, external DLL functions | Arbitrary imperative/external code; no schema validation or typed anomalies; editor UI context only ([Templates](https://www.sweetscape.com/010editor/manual/IntroTemplates.htm), [Custom Variables](https://www.sweetscape.com/010editor/manual/CustomVariables.htm)) |
| **Peach Pit XML** | Partial: data-model pit can parse input into an in-memory XML tree, but orientation is fuzzing/generation; no field-tree anomaly model | Yes: DataModel → rendered/fuzzed output via publishers | Yes: mutations and explicit values/fixups produce invalid output; fixups recompute unless field/value is pinned/mutated | `<Relation type="size" of="...">`, `<Fixup>` classes for checksums/HMAC/sequence increments; one-way generation hooks; fixed `value=` attributes; no parse-side check/pin duality | XML elements/refs, custom fixup classes, publishers, separate fuzzer XML sessions | Complex XML models/fuzzer configs; custom fixup code; no typed validation of malformed trees in artifacts ([Mozilla Peach README](https://github.com/MozillaSecurity/peach), [EapTlv.xml](https://github.com/brad-anton/dot1x-peachpits/blob/master/EapTlv.xml), [Radius.xml](https://github.com/brad-anton/dot1x-peachpits/blob/master/Radius.xml)) |
| **Boofuzz / Sulley** | No: generation/mutation framework; response callbacks only | Yes: `Request`/`Block`/primitives rendered to bytes | Yes: per-element mutations, fuzzable checksums/sizes/delims/strings; explicit `fuzz_values` | `Size` and `Checksum` blocks bound to named blocks; checksum fuzzable by default; `Repeat`/`Mirror`/dependencies; imperative block names not expressions | Python subclass `Fuzzable`/`FuzzableBlock` | Python tool, no parser; mutation engine creates malformed cases but has no schema/anomaly validation of them ([boofuzz](https://boofuzz.readthedocs.io/en/stable/user/protocol-definition.html), [Sulley](https://github.com/OpenRCE/sulley)) |
| **Netzob** | Inference from traces into vocabulary/grammar models (not a schema-driven dissector) | Yes: traffic generation from inferred/modeled vocabulary + state machine | Fuzzing supports mutation and generation | Format/grammar inference; no documented first-class checksum/length relation declaration comparable to Peach/RecordFlux | Python API/CLI, import PCAP, export to Wireshark/Scapy/Peach/Sulley | Inference heuristics can be wrong/ambiguous; semi-automatic; GPL-3.0 library ([Netzob](https://github.com/netzob/netzob)) |
| **P4-16 headers** | Yes: state-machine parser with `extract`, `verify`, stacks/unions; rejects invalid via parser `error` | Yes: control-block `packet_out.emit()` of valid headers/stacks/structs; no separate declarative deparser | Yes: header fields are mutable, so wrong lengths/checksums can be emitted; but no generic byte-layout construction | No declared dependency graph; recomputation is imperative control/parser logic; `verify` rejects invalid rather than flagging anomaly | P4 programs, targets, externs; compile-time fixed headers/stacks | Deterministic parser/deparser with bounds checks and `verify`; limited grammar (fixed stack sizes, no nested stacks, compile-time constraints) ([P4-16](https://p4lang.github.io/p4-spec/docs/P4-16-v1.2.0.html)) |
| **Protobuf-style IDL** | Yes: generated typed parser for TLV wire format; schema required for names/types | Yes: generated serializer/builders compute framing/varints | Limited/bypass: generated serializer expects valid typed messages; malformed layouts require hand-encoding/unknown fields | Lengths/framing computed by generated serializer; no declarative checksum/size relations or pin/override hooks | `.proto` fields/options/extensions/unknown fields; many language targets | Mature typed parsers with limits, but strict valid-message semantics; no tolerant field tree or malformed-build model ([protobuf encoding](https://protobuf.dev/programming-guides/encoding/)) |
| **DFDL** | Yes: recursive-descent parser from XSD + DFDL annotations; potentially unbounded lookahead | Yes: symmetric unparser (optional in spec; Daffodil implements); infoset augmentation fills defaults/calculated values | Partial: reject elements capture malformed parse data (should fail unparse); `outputValueCalc` overwrites infoset values; pinning wrong values needs trickery | `inputValueCalc` (parse-time, no wire representation) and `outputValueCalc` (unparse-time, ignores infoset value) cannot coexist on one element; generic expressions for lengths/counts/checks | XSD schema + DFDL properties + variables/functions; Daffodil extensions | Declarative parser/unparser with formal spec, but complex semantics and potentially unbounded lookahead; malformed tolerance is explicit via reject elements ([DFDL spec](https://daffodil.apache.org/docs/dfdl/), [best practices](https://daffodil.apache.org/dfdl-best-practices/)) |
| **Hammer** | Yes: bit-oriented parser combinators with multiple backends | No: parser only; MCHammer separately generates parser/unparser | N/A | None built-in | Combinator API in C + language bindings | Focused on full-recognition bit-level parsing; no generation, so no parse/build differential inside the DSL ([Hammer](https://github.com/UpstandingHackers/hammer)) |
| **RecordFlux** (adjacent) | Yes: generated verifiable parser from graph-based message types | Yes: generated message constructors/generators; field assignment statements build messages | Constructs messages field-by-field; explicit values can be assigned; consistency with size aspects checked/generated by generated code | `First`/`Size` aspects, `Checksum` aspect with coverage + `Valid_Checksum` check/generate point; checksum algorithm supplied by host code; no pin-wrong primitive documented | Ada/SPARK message specs, parameters, state machines | Formal specification and verification/SPARK generation; safer than ad-hoc parsers; less flexible for malformed/anomaly capture ([RecordFlux language reference](https://github.com/AdaCore/recordflux/blob/main/doc/language_reference/language_reference.rst)) |
| **EverParse 3D / EverCDDL** (adjacent) | Yes: verified parsers/validators from 3D/QuackyDucky; EverCDDL generates C/Rust parsers for CBOR/CDDL | EverCDDL generates serializers; 3D docs focus on validators | Serializer generates valid encodings; not designed as a malformed-build tool | Data-dependent layouts exist; EverCDDL generates data types/parsers/serializers; no first-class "pin computed field wrong" model found | DSL per frontend; refined C/Rust output | Strong safety guarantees: memory/arithmetic safety, no double fetch, no writes, no heap allocation for validators (3D docs) ([EverParse](https://github.com/project-everest/everparse), [3D manual](https://raw.githubusercontent.com/project-everest/everparse/master/doc/3d.rst)) |

## Recommended shape for Wire's declarative layer format

### Design principles

1. **One schema, two derived engines.** The declarative layer must define a single layout + semantics from which both `dissect` and `build` are derived mechanically. Do not permit separate "parse grammar" and "build grammar" files (the Wireshark/Spicy/Kaitai/DFDL lesson: parse-only vs build-only systems drift and manufacture parser differentials). Verify the symmetry with generated round-trip tests on every schema.

2. **Field paths are the stable public contract.** Every field/container gets a stable path segment (`ipv4.options[1].len`), stable bit offset/width (when static) or resolved offset/width in the result tree, raw bytes, interpreted value, and optional semantic type (`enum`, `ipv4`, `string`). Preserve unknown/padding/trailing bytes as addressable leaves so mutations can target them.

3. **No parse errors for untrusted bytes; anomalies are typed data.** A field that is truncated, malformed, length-inconsistent, enum-invalid, overlapping, or unsupported becomes a field node (possibly with partial raw bytes and an opaque remainder) plus anomaly records `{code, path, bit_offset, raw, expected?, detail?}`. Parsing returns a tree and a list of anomalies, never throws for wire input. Match Wireshark's vocabulary of specific reasons plus expert-severity-like levels, but make anomaly codes a closed enum (schema-versioned) so LLM results and Cases can group/filter them.

4. **Computed fields are declared relations with explicit parse/build semantics and pinning.**
   - A computed field declaration says: relation kind (`length`, `count`, `checksum`, `derived`), what it covers (sibling/subtree/layer/prefix/pseudo-header), expression or algorithm hook, width/endian, and behavior for parse and build.
   - On parse, the engine evaluates the relation where possible, compares with the wire value, and records `computed_mismatch` (or `bad_checksum` / `length_mismatch`) as an anomaly with both wire and expected values. It never discards the wire value; the field tree keeps both raw wire value and computed interpretation.
   - On build, an unpinned computed field is auto-filled in dependency order. A pinned field keeps the supplied raw value and suppresses the auto-fill for that field only; other computed fields still compute from the resulting tree. This is the schema-level representation of "valid except for one lie".
   - A case edit to a computed path is therefore first-class (`pin: true` in the edit), recorded in the Case JSON, and replayable. Avoid modes where a "fixup" silently overwrites an explicit value (DFDL `outputValueCalc`), or where consistency checks categorically reject the pinned state (Kaitai `_check`).
   - Order computed evaluation topologically. If a checksum covers a length field that covers a payload, define passes explicitly (or fixpoint with an iteration cap) and reject cycles in schema validation.

5. **Keep the expression language total and bounded; put complex algorithms behind typed hooks.** Length/count/condition expressions should be pure, side-effect-free, non-Turing-complete, with bounded integer/bit operations and bounds-checked indexing of already-resolved fields. Checksums/crypto/compression/string decoding that need real code should be named, typed hooks implemented in Rust (and perhaps WASM) with declared input byte ranges and output type. This matches RecordFlux's split (declared coverage, host-supplied checksum) while keeping agent-authored schemas from becoming arbitrary programs like 010 Editor templates or Wireshark C.

6. **Static schema validation for totality and non-ambiguity.**
   - Every field either consumes bits or is explicitly computed/zero-width; every variably sized repeat has a bound or an explicit trust-the-wire-length rule with a safety cap; no recursive types without a depth cap.
   - Reject ambiguous overlapping alternatives (no implicit backtracking/unbounded lookahead like DFDL); dispatch must be decided by explicit discriminators/expressions, or by a declared `try` list with deterministic priority and recording of the chosen branch.
   - Disallow unbounded allocation from a length field before checking remaining buffer; lengths are clamped by buffer bounds and yield `truncated`/`length_out_of_range` anomalies.
   - Validate that computed dependency graphs are acyclic (or have explicit ordered phases) and that every reference path exists and has compatible type.

7. **Explicit context for cross-layer relations.** Checksums over pseudo-headers (IPv4/UDP), TLS record lengths over decrypted plaintext, and QUIC/HTTP varints need context from outer layers or session state. The schema should declare named context inputs (e.g. `context.ipv4.src`, sibling layer length, stream reassembly state) rather than letting expressions reach globally, and the runtime should show missing-context as an anomaly (`context_unavailable`) rather than fail parsing.

8. **Versioned schema + stable paths for Cases.** Include `schema_version` and a layer content ID/hash in outputs and Cases. Renames should preserve old path aliases or record a migration; Cases must not silently apply to a changed schema.

### Small example (TOML schema + JSON Case)

```toml
schema_version = 1

[[layer]]
id = "udp"
name = "UDP"
parent = "ipv4"
ip_protocol = 17
path = "udp"
byte_order = "be"

[[layer.field]]
id = "src_port"
type = "u16"
bits = 16

[[layer.field]]
id = "dst_port"
type = "u16"
bits = 16

[[layer.field]]
id = "length"
type = "u16"
bits = 16
# "auto" on parse means: compute expected value and compare; never abort.
# "auto" on build means: fill unless pinned by a Case edit.
[field.computed]
kind = "length"
of = { path = "udp", unit = "bytes" }
on_parse = "check"
on_build = "auto"

[[layer.field]]
id = "checksum"
type = "u16"
bits = 16
[field.computed]
kind = "checksum"
of = { path = "udp", unit = "bytes" }
pseudo_header = "ipv4"
algorithm = "internet_checksum"
on_parse = "check"
on_build = "auto"

[[layer.field]]
id = "payload"
type = "bytes"
size = { ref = "length", offset = -8 }   # declared in bytes; bounded by buffer
on_truncated = "anomaly"                  # keep partial bytes + truncated anomaly
```

```json
{
  "schema": "udp@1",
  "layer_path": "udp",
  "edits": [
    {
      "path": "udp.length",
      "raw": "0x0020",
      "pin": true,
      "expect": ["length_mismatch"]
    }
  ]
}
```

Semantics of the example: a normal build fills `udp.length` and `udp.checksum` from the payload/pseudo-header; the Case pins `udp.length` to 32 while leaving the payload longer, so the builder still emits a checksum computed over the actual bytes (unless that too is pinned), and the dissector of the resulting bytes records `length_mismatch` while preserving the full tree and remaining bytes as addressable leaves. Every edit names a field path; every mutation is replayable without touching Rust.

### Suggested field vocabulary for schema validation

- **Types**: `uN`/`iN` (bit width + endian), `bits(N)`/bitfield packing, `bool`, `enum(expr)`, `bytes(size=..., terminator=...)`, `string(encoding, terminator/size)`, `struct`, `repeat(count/until/eos, max=...)`, `switch(on=...)`, `opaque` (unparsed remainder), `padding`.
- **Relations**: `size`/`length` (bytes/bits, inclusive/exclusive, header/trailer adjustments), `count` (elements), `checksum`/`crc` (coverage ranges, pseudo-headers), `derived` (pure expression from fields/context).
- **Raw/interpreted separation**: every leaf records raw bytes/bits even when the interpreted view is an enum/string/address; the interpreted view is a projection, never destructive (unlike libraries that transform bytes into typed structs and lose the original encoding).
- **Anomaly codes**: at least `truncated`, `length_mismatch`, `bad_checksum`, `invalid_enum`, `out_of_range`, `trailing_bytes`, `overlap`, `unsupported_version`, `context_unavailable`, `opaque_remainder`, `branch_unmatched`.
- **Hooks**: named, typed, deterministic transforms for crypto/compression/checksum algorithms; hooks declare whether they can fail and map failures to anomaly codes rather than exceptions.

## What to avoid

- **Avoid abort-on-first-error parsing semantics.** Kaitai throws on EOF/validation; Spicy aborts by default; Wireshark exceptions can stop Info-column work. Wire already plans typed anomalies — keep the parser total over byte inputs and return partial trees with anomaly lists. ([Kaitai user guide](https://doc.kaitai.io/user_guide.html), [Spicy error handling](https://docs.zeek.org/projects/spicy/en/latest/programming/parsing.html))
- **Avoid read-only derived fields with no pin/override path.** Kaitai value instances have no setters and cache stale values until `_invalidate`; DFDL `outputValueCalc` ignores the infoset value; Peach/Boofuzz fixups recompute unless explicitly bypassed. Make `auto` vs `pinned` a first-class per-field state in the tree and Case JSON. ([Kaitai serialization guide](https://doc.kaitai.io/serialization.html), [DFDL spec](https://daffodil.apache.org/docs/dfdl/), [Peach fixups](https://github.com/brad-anton/dot1x-peachpits/blob/master/Radius.xml))
- **Avoid separate parse-only and build-only definitions.** Wireshark/Spicy/BinPAC/Kaitai parse-only, and Peach/Boofuzz build-only, each miss the opposite direction; combining them independently is how parser differentials arise. One schema must own layout and computed semantics for both directions, with round-trip differential checks. ([LangSec Seven Turrets](http://langsec.org/papers/langsec-cwes-secdev2016.pdf))
- **Avoid imperative/Turing-complete or native code in protocol definitions.** 010 Editor templates are C-like scripts with functions and external DLL calls; Wireshark dissectors are C; Lua/Peach fixups are code. For agent-authored schemas, prefer total expressions plus small typed hooks, validated statically. ([010 limitations](https://www.sweetscape.com/010editor/manual/TemplateLimitations.htm), [010 templates](https://www.sweetscape.com/010editor/manual/IntroTemplates.htm))
- **Avoid hidden or bidirectional-mismatched computed properties.** DFDL cannot put `inputValueCalc` and `outputValueCalc` on the same element; P4 deparsers emit whatever field values exist; Kaitai makes callers precompute fixed stream sizes and sets lengths manually. Declare one relation object with explicit parse-check and build-fill semantics, not two unrelated annotations. ([DFDL spec](https://daffodil.apache.org/docs/dfdl/), [P4 spec](https://p4lang.github.io/p4-spec/docs/P4-16-v1.2.0.html), [Kaitai serialization](https://doc.kaitai.io/serialization.html))
- **Avoid ambiguous/unbounded parsing.** Heuristic dissectors are explicitly "not 100% bullet proof"; DFDL parsers may have potentially unbounded lookahead; Spicy error recovery searches for synchronization points and trial-parses. Wire should require deterministic dispatch declarations and cap lookahead/repeats/backtracking; if heuristics are supported, label the chosen layer as heuristic and make it reproducible from the Case. ([README.heuristic](https://gitlab.com/wireshark/wireshark/-/raw/master/doc/README.heuristic), [DFDL spec](https://daffodil.apache.org/docs/dfdl/), [Spicy error recovery](https://docs.zeek.org/projects/spicy/en/latest/programming/parsing.html))
- **Avoid unbounded allocation and trust in length fields.** Kaitai `size: my_len` can create huge substreams from arbitrary input; 010 templates can loop/functions over arbitrary lengths; Wireshark relies on `tvbuff` bounds. Clamp sizes to remaining input, cap allocations/depth/iterations, and report anomalies. ([Kaitai user guide](https://doc.kaitai.io/user_guide.html), [010 templates](https://www.sweetscape.com/010editor/manual/IntroTemplates.htm))
- **Avoid malformed generation as "mutate some bytes and hope".** Boofuzz's fuzzable checksum and Peach fixups/mutations are useful but have no semantic expectation metadata. Wire's Cases should name the lying field path, the expected anomaly, and optionally the pinned raw value, so an LLM can see exactly what invariant was violated. ([boofuzz Checksum](https://boofuzz.readthedocs.io/en/stable/user/protocol-definition.html))
- **Avoid treating schema errors like wire anomalies.** Invalid TOML/types/undefined paths/cycles are developer errors and should fail schema loading with clear diagnostics; only parsed wire data gets anomaly flags. Mixing them makes it impossible to tell a broken protocol definition from a malformed packet.
- **Avoid leaking non-deterministic or cached derived state.** Kaitai's value-instance caching requires explicit invalidation after edits; Wire should recompute the dependency slice deterministically after any edit/pin and include the computed/pinned state in results.

## Open questions

1. **What is the authoritative length on parse when the wire length lies?** If `ipv4.total_len` or a TLV `length` controls child extent, should the parser trust the wire length (bounded to available bytes, flagging mismatch against actual payload) or parse to the inferred true end? This affects tree shape, anomaly paths, and how `length_mismatch` cases replay. Likely needs a per-relation policy (`authoritative = "wire" | "inferred"`) rather than one global choice.
2. **How should pinning interact with parse boundaries?** A pinned `length` is easy on build but ambiguous on re-dissect: does Wire remember the pin in the Case and report expected mismatch, or re-derive tree shape from pinned value? Case replay must be deterministic across versions.
3. **What exact computation model handles overlapping relations?** Checksums cover length fields that cover payloads; some checksums need pseudo-headers from outer layers; some formats have checksums over decrypted plaintext (TLS). Need a small, analyzable dependency/phase model (including `context` inputs and optional fixpoint) and static cycle detection.
4. **How are stateful/stream protocols represented declaratively?** TCP reassembly, TLS record layer/keys, HTTP/2 HPACK dynamic tables, WebSocket fragmentation, and QUIC invariants/crypto are not pure per-packet field layouts. Which parts are declarative schema (frames/fields) and which are a separate, still-deterministic Rust stream/pipeline layer? Spicy's sinks and Wireshark's `tcp_dissect_pdus`/reassembly tables are useful references. ([WSDG reassembly](https://www.wireshark.org/docs/wsdg_html_chunked/ChDissectReassemble.html), [Spicy reassembly](https://docs.zeek.org/projects/spicy/en/latest/programming/parsing.html))
5. **What is the expression language's exact power and safety envelope?** Total functional expressions with bounded integers/bytes/slices? How are bitfields, big/little bit order, varints, and RFC-style length adjustments (e.g., options length = `(ihl-5)*4`) expressed concisely without becoming a general programming language? Kaitai's expression language and RecordFlux's `Size`/`First` expressions are starting points. ([Kaitai user guide](https://doc.kaitai.io/user_guide.html), [RecordFlux language reference](https://github.com/AdaCore/recordflux/blob/main/doc/language_reference/language_reference.rst))
6. **How should algorithm hooks be specified and versioned?** Checksum/CRC/crypto hooks need stable IDs, declared coverage/params, and clear failure modes; should they be Rust trait objects, WASM modules, or built-ins with expression fallbacks? How do custom layers from agents declare hooks without gaining arbitrary code execution?
7. **Can Wire import `.ksy` (or another schema) as a bootstrap path?** Importing existing Kaitai specs could seed custom layer coverage, but mapping its strict error/validation model to Wire's anomaly tree and its serialization limitations to auto/pin semantics needs a documented lowering (what maps to fields, what maps to relations, what is unsupported).
8. **What is the right annotation/reporting model for LLM consumption?** Should the schema carry human/agent-facing labels, categories, and grouping hints per layer/field/anomaly, and should `expect` anomaly lists in Cases be mandatory or advisory? How do we compactly report a tree with hundreds of fields while keeping exact paths and bit offsets available?
9. **How much of the malformed-build space needs explicit schema primitives vs raw/pin edits?** Pinning computed fields covers lies about lengths/checksums, but truncated fields, overlapping fields, duplicate records, and arbitrary trailing bytes may need first-class Case edit operators (`truncate_at`, `raw_override`, `duplicate_field`, `overlap`) with defined serialization order.
10. **What static guarantees can we enforce for untrusted agent-authored schemas?** Beyond acyclic dependencies and bounded loops: maximum layer nesting, maximum field count/tree size, expression cost limits, regex/string-decoder restrictions, and a schema-fuzzing harness that tests every declarative layer against random/mutated bytes before allowing it to run in an engagement. RecordFlux/EverParse show the value of verification, but Wire likely needs pragmatic runtime limits plus differential tests rather than full proof.
