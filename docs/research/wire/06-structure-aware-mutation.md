# 06 — Structure-aware, grammar-based, and IR-based mutation

## Summary

The literature converges on one lesson for parser targets: raw byte havoc is mostly spent failing syntax and length/checksum checks, so effective fuzzers operate on a *typed tree or IR* and then lower it to bytes. Nautilus reports order-of-magnitude coverage gains over AFL by mutating derivation trees instead of bytes ([NDSS 2019](https://www.ndss-symposium.org/ndss-paper/nautilus-fishing-for-deep-bugs-with-grammars/)); Gramatron reports up to 24.2% more coverage and 98% faster input production vs. parse-tree fuzzers by moving from trees to grammar automatons ([ISSTA 2021](https://doi.org/10.1145/3460319.3464814)); AFLSmart reports up to 87% branch-coverage improvement and 42 zero-days/22 CVEs using chunk-level "virtual file structure" operators and a validity-based power schedule ([TSE 2019](https://thuanpv.github.io/publications/TSE19_aflsmart.pdf)) ([abstract/DOI](https://doi.org/10.1109/TSE.2019.2941681)).

Five design conclusions matter for Wire:

1. **Operators should target semantic nodes, not offsets.** The strongest operators across tools are node-level *mutate/replace, splice from another corpus case, delete, duplicate/repeat, and insert*, plus field-level *set* and *interesting-value* mutation. Examples: Nautilus' random/recursion/splice tree mutations ([LibAFL port](https://github.com/AFLplusplus/LibAFL/blob/main/crates/libafl/src/mutators/nautilus.rs)), Gramatron's random/splice/recursion terminal-stream mutations ([LibAFL port](https://github.com/AFLplusplus/LibAFL/blob/main/crates/libafl/src/mutators/gramatron.rs)), AFLSmart's chunk delete/splice/adopt-child operators ([source](https://github.com/aflsmart/aflsmart/blob/master/afl-fuzz.c)), and Fuzzilli's input/operation/splice/code-generation mutators ([docs](https://github.com/googleprojectzero/fuzzilli/blob/main/Docs/HowFuzzilliWorks.md)).
2. **Fixups are as important as mutations.** Lengths, checksums, and derived values must either be recomputed consistently or deliberately held as lies. Tools solve this in four recurring ways: post-mutation repair callbacks (libprotobuf-mutator's `PostProcessorRegistration`, [README](https://github.com/google/libprotobuf-mutator#mutation-post-processing-experimental)); grammar/template logic that recomputes derived fields while unparsing ([Nautilus scripts](https://github.com/nautilus-fuzz/nautilus), [FormatFuzzer](https://github.com/uds-se/FormatFuzzer)); feedback-driven comparison solving (RedQueen/CmpLog, [NDSS 2019](https://www.ndss-symposium.org/ndss-paper/redqueen-fuzzing-with-input-to-state-correspondence/), [AFL++ CmpLog](https://github.com/AFLplusplus/AFLplusplus/blob/stable/instrumentation/README.cmplog.md)); and "computed value, then optional modification" abstractions that let a fuzzer explicitly lie about computed fields (TLS-Attacker Modifiable Variables, [README](https://github.com/tls-attacker/TLS-Attacker#modifiable-variables), [ModifiableVariable](https://github.com/tls-attacker/ModifiableVariable)).
3. **Deterministic mutation is a first-class output.** Good prior art records the seed *and* the mutation chain: libFuzzer prints `MS:` mutation sequences ([FuzzerMutate.cpp](https://github.com/llvm/llvm-project/blob/main/compiler-rt/lib/fuzzer/FuzzerMutate.cpp)), Fuzzilli writes a `.history` of exact mutations/splices/codegen steps with `--inspect` ([HowFuzzilliWorks](https://github.com/googleprojectzero/fuzzilli/blob/main/Docs/HowFuzzilliWorks.md)), Radamsa writes seed + per-testcase metadata with `-M` ([manual](https://gitlab.com/akihe/radamsa/-/raw/develop/doc/radamsa.1)), TLS-Attacker/ModifiableVariable has a typed JSON schema for modification chains ([README](https://github.com/tls-attacker/ModifiableVariable#modifiable-variables-in-json)), and AFL++ exposes `describe()` and `introspection()` hooks ([custom mutators](https://github.com/AFLplusplus/AFLplusplus/blob/stable/docs/custom_mutators.md)).
4. **Counts and planning belong in the mutator API.** AFL++ custom mutators have `fuzz_count()` to tell the driver how many attempts to make for a queue entry ([docs](https://github.com/AFLplusplus/AFLplusplus/blob/stable/docs/custom_mutators.md)); Radamsa has `-n` and deterministic `-s` seeds ([manual](https://gitlab.com/akihe/radamsa/-/raw/develop/doc/radamsa.1)); libFuzzer has `-runs`/`-max_len` ([docs](https://llvm.org/docs/LibFuzzer.html)). Wire's "compute count before expansion" fits this lineage, but the serialized Case should still be canonical and bounded.
5. **Legibility is best served by a small, typed, path-addressed op vocabulary with explicit fixup policy and lineage.** Tools that already do this well: TLS-Attacker's JSON modification schema, Fuzzilli's textual IR + history, FormatFuzzer's mutable decision seeds ([README](https://github.com/uds-se/FormatFuzzer)), and AFL++'s `describe`/`introspection` fields. ChatAFL shows an LLM can recover protocol grammars/state from prose specs and mutate at message level ([NDSS 2024](https://doi.org/10.14722/ndss.2024.24556)); Wire's JSON ops are a better fit for LLM authoring when they are canonical, replayable, and named like protocol concepts (`pin`, `splice`, `drop_layer`) rather than byte offsets.

---

## Per-technique notes

### libprotobuf-mutator (LPM) and LPM-based network fuzzing

- LPM mutates a protobuf message tree: adds/deletes fields, mutates values, and copies/clones values between compatible fields, including repeated fields and `oneof` alternatives; default string mutation deletes/inserts random bytes and flips bits, default integer mutation just flips one bit ([mutator.cc](https://github.com/google/libprotobuf-mutator/blob/master/src/mutator.cc), [README](https://github.com/google/libprotobuf-mutator)). The README explicitly says field mutation logic is basic and should be overridden for better results.
- LPM's **post-processing** hook registers deterministic callbacks per message type after every mutation, motivated by constraints/checksums that otherwise block the fuzzer; callbacks must be deterministic and not corrupt corpus/reproducer inputs ([README](https://github.com/google/libprotobuf-mutator#mutation-post-processing-experimental)). This is the canonical "recompute/fixup after mutation" pattern.
- For network-facing structured targets, Envoy uses `DEFINE_PROTO_FUZZER` with LPM so tests work on typed protobuf objects rather than raw buffers, and protobuf crash inputs are serialized in text-proto format, which is easy to inspect and add to seed corpora ([Envoy fuzz README](https://github.com/envoyproxy/envoy/blob/main/test/fuzz/README.md)). This is the main practical lesson for Wire: typed tree editing plus text-legible crash cases, with explicit fixups for protocol invariants.

### Fuzzilli / FuzzIL (IR-based mutation)

- Fuzzilli defines a custom intermediate language, FuzzIL, whose programs are lists of instructions with variables; mutations operate on dataflow (replace an instruction input with another variable), operation parameters, splicing a self-contained instruction slice from another program, and code generation with type-aware generators ([HowFuzzilliWorks](https://github.com/googleprojectzero/fuzzilli/blob/main/Docs/HowFuzzilliWorks.md), [README](https://github.com/googleprojectzero/fuzzilli)).
- FuzzIL is designed for syntactic correctness by construction and easy lifting to the target language; programs serialize to protobuf for corpus/network sync and have a textual representation via `FuzzILTool` ([HowFuzzilliWorks](https://github.com/googleprojectzero/fuzzilli/blob/main/Docs/HowFuzzilliWorks.md)).
- `--inspect` writes a `.history` alongside each program recording the exact mutation/splice/codegen steps; minimization removes unnecessary instructions while preserving newly discovered edges, and mutations revert if they produce semantically invalid programs ([HowFuzzilliWorks](https://github.com/googleprojectzero/fuzzilli/blob/main/Docs/HowFuzzilliWorks.md)). For Wire, this is a strong template for IR-level ops, history files, and mutation rejection.

### Nautilus and Gramatron (grammar fuzzing)

- **Nautilus** generates inputs from a CFG as derivation trees and performs complex tree mutations, then unparses to concrete input; Nautilus 2.0 adds Python grammar rules/scripts for context-sensitive constructs (e.g., matching XML open/close tags), binary protocols, and regex terminals that are generated but not incrementally mutated ([repo README](https://github.com/nautilus-fuzz/nautilus)). Its three tree mutation modes are random subtree mutation, recursion mutation, and splicing subtrees from corpus chunks ([LibAFL Nautilus mutators](https://github.com/AFLplusplus/LibAFL/blob/main/crates/libafl/src/mutators/nautilus.rs)). The paper reports combining grammars with coverage feedback dramatically increases parser acceptance and finds bugs in ChakraCore, PHP, mruby, Lua ([NDSS 2019](https://www.ndss-symposium.org/ndss-paper/nautilus-fishing-for-deep-bugs-with-grammars/)).
- **Gramatron** argues parse-tree mutators make localized small changes and bias generation toward recursion-heavy structures. It compiles a CFG into a grammar automaton, generates inputs from automaton states, and redesigns mutations to be more aggressive/large-scale: random truncation + regeneration from the current automaton state, splice at matching states, and recursion mutation that repeats a feature between two occurrences of a state ([paper/DOI](https://doi.org/10.1145/3460319.3464814), [repo](https://github.com/HexHive/Gramatron), [LibAFL implementation](https://github.com/AFLplusplus/LibAFL/blob/main/crates/libafl/src/mutators/gramatron.rs)). It reports 98% faster input production, 24% smaller representations, up to 24.2% more coverage, and 6.4× faster bug-trigger synthesis than Nautilus variants ([abstract](https://doi.org/10.1145/3460319.3464814)).
- Practical takeaway: path-addressed grammar/tree ops (replace, repeat a recursive region, splice at matching symbol) are the grammar-native analogue of Wire's `set`/`repeat`/`splice` on layers and fields; recursion limits are necessary (Gramatron recommends starting a `stack_limit` of 5 for self-embedding rules, [repo README](https://github.com/HexHive/Gramatron)).

### FormatFuzzer (010 templates → generators/parsers)

- FormatFuzzer compiles a 010 Editor binary template (`.bt`) into C++ that acts as parser, mutator, and fast generator; valid inputs are generated independently of the target and it integrates with AFL++ as custom generator/mutator ([arXiv](https://arxiv.org/abs/2109.11277), [repo](https://github.com/uds-se/FormatFuzzer)).
- It keeps a **decision file**: bytes of parsing/generation choices; parsing an input produces `input.dec`, and generating from that decision file reproduces the exact file. Mutating decision-file bytes generates similar inputs that stay valid; AFL can mutate decision files while the target receives translated binaries ([README](https://github.com/uds-se/FormatFuzzer#decision-files)). This is an elegant replayable-seed representation, though less semantically legible than path-addressed ops.
- Templates carry context-sensitive "good values" for lookahead functions and fields, and `ffcompile` mines interesting values from comparisons used by template lookaheads; the generator picks known-good values with a small "evil value" probability (1/128) ([README](https://github.com/uds-se/FormatFuzzer#creating-and-customizing-binary-templates)). It relies on template-callable checksum/compression functions (boost/zlib) to construct valid files ([README](https://github.com/uds-se/FormatFuzzer)).
- FormatFuzzer reports detecting previously unknown memory errors in ffmpeg and timidity on complex formats like MP4 and ZIP ([arXiv abstract](https://arxiv.org/abs/2109.11277)).

### AFL++ custom mutators and the `AFL_CUSTOM_MUTATOR` ecosystem

- AFL++ custom mutators are loaded through `AFL_CUSTOM_MUTATOR_LIBRARY` (C/C++ `.so`, Rust experimental, or Python `AFL_PYTHON_MODULE`), can be chained in one semicolon-separated list, run as the first non-deterministic stage, and can be made exclusive with `AFL_CUSTOM_MUTATOR_ONLY` ([custom_mutators.md](https://github.com/AFLplusplus/AFLplusplus/blob/stable/docs/custom_mutators.md)).
- The API is a treasure chest of legibility/replay hooks:
  - `fuzz_count()` lets the mutator choose how many attempts happen for an input, useful when not in mutator-only mode;
  - `fuzz()` receives `add_buf` for splicing and can opt out with `splice_optout()`;
  - `describe()` returns a description of the last mutation, used to name written test-case files after a crash;
  - `introspection()` returns a string reporting the exact mutations used when a new queue entry/crash/timeout is found;
  - `post_process()` converts mutated intermediate data (e.g., protobuf) to target format and must not make random changes; it can also drop invalid results;
  - `fuzz_send()` supports targets that need the fuzzer to send data over IPC/TCP;
  - custom `init_trim`/`trim`/`post_trim` preserve structure during trimming when generic trimming would destroy the format ([custom_mutators.md](https://github.com/AFLplusplus/AFLplusplus/blob/stable/docs/custom_mutators.md)).
- AFL++ also integrates a honggfuzz mutator as a custom mutator ([features.md](https://github.com/AFLplusplus/AFLplusplus/blob/stable/docs/features.md)) and supports multiple mutators in sequence; this is the closest prior art to Wire's "seeded deterministic strategies" wrapper and suggests exposing each strategy's count/description through the same interface.

### Superion (grammar-aware greybox fuzzing)

- Superion extends AFL with AST-level mutations: parse input with an ANTLR grammar, choose another queue input, parse it, and replace a subtree of the target with a subtree from itself or a supplementary sample; ANTLR-generated parsers for JS/XML/etc. ([repo README](https://github.com/zhunki/Superion), [ICSE 2019 paper](https://github.com/zhunki/Superion/blob/master/Superion%20Grammar-Aware%20Greybox%20Fuzzing.pdf)).
- It supports the classic "subtree splice" pattern (Wire's `splice`/`reorder` by subtree), and shows that adding grammar-aware splicing to an existing byte fuzzer can be done as one mutation strategy rather than a full rewrite.

### AFLSmart (virtual file structure + Peach pits)

- AFLSmart uses a Peach input model (`.xml` pit) to assign each input a hierarchical chunk structure and a **validity percentage**; higher-order mutation operators work on this virtual structure rather than raw bits ([repo](https://github.com/aflsmart/aflsmart), [TSE paper](https://thuanpv.github.io/publications/TSE19_aflsmart.pdf)).
- The implementation's `higher_order_fuzzing` performs three chunk operations chosen probabilistically: delete a chunk, splice a same-type chunk from another queue entry into the target, and adopt a child chunk from a same-type parent chunk in another seed ([afl-fuzz.c](https://github.com/aflsmart/aflsmart/blob/master/afl-fuzz.c)). Peach also exports chunk boundaries and validity to drive scheduling; AFLSmart prioritizes inputs likely to pass parsing ([README](https://github.com/aflsmart/aflsmart)).
- Reported results: up to 87% branch coverage improvement over AFL on chunk-based formats, 42 zero-days in widely used tools/libraries, 22 CVEs ([TSE abstract](https://doi.org/10.1109/TSE.2019.2941681)).

### WEIZZ (automatic input-to-state / comparison inference)

- WEIZZ learns chunk-based structure without a format spec by identifying dependencies between input bytes and comparison instructions and assigning tags that characterize parsing/processing logic; those tags become building blocks for structure-aware mutations on chunks and fields ([ISSTA 2020 abstract](https://api.openalex.org/works?filter=doi:10.1145/3395363.3397372), [repo](https://github.com/andreafioraldi/weizz-fuzzer)).
- It targets unknown chunk-based binary formats, not general-purpose fuzzing; structural mutations are inspired by AFLSmart, and the QEMU tracer includes checksum patching and context-sensitive coverage (the LLVM tracer is noted as experimental and lacks those) ([repo README](https://github.com/andreafioraldi/weizz-fuzzer)).
- Wire relevance: comparison/tag metadata can drive *automatic path suggestions* and checksum fixups when a static dissector is missing or incomplete, and comparisons reveal which fields the parser actually checks.

### RedQueen / CmpLog (magic bytes and checksums)

- RedQueen observes that input bytes often end up nearly unchanged in program state and exploits "input-to-state correspondence" to solve magic bytes and nested checksum tests automatically without source code, taint tracking, or symbolic execution; it reports finding >100% of LAVA-M planted bugs and 65 new bugs/16 CVEs ([NDSS 2019 abstract](https://www.ndss-symposium.org/ndss-paper/redqueen-fuzzing-with-input-to-state-correspondence/)). 
- AFL++ implements CmpLog as an enhanced Redqueen implementation, logging comparison operands in shared memory via a separately compiled CmpLog binary (`AFL_LLVM_CMPLOG=1`, run with `-c`); at present the supported mutator uses input-2-state instructions ([AFL++ CmpLog README](https://github.com/AFLplusplus/AFLplusplus/blob/stable/instrumentation/README.cmplog.md), [features.md](https://github.com/AFLplusplus/AFLplusplus/blob/stable/docs/features.md)).
- Redqueen/CmpLog matters to Wire in two ways: (1) magic/constant fields (`set` with dictionary values harvested from comparisons) and (2) discovering checksum/length constraints that must be *fixed up* after mutation. Note that `post_process` cannot be random, so CmpLog-style solving is a separate repair pass, not a post-processor hack ([custom_mutators.md](https://github.com/AFLplusplus/AFLplusplus/blob/stable/docs/custom_mutators.md)).

### TLS-Attacker and Modifiable Variables (field-level modifications)

- TLS-Attacker models protocol flows as `WorkflowTrace`s with layers (TLS/DTLS/HTTP/etc.) and lets users define modifications to specific message fields ([README](https://github.com/tls-attacker/TLS-Attacker)). The CCS'16 paper is "Systematic Fuzzing and Testing of TLS Libraries" ([link](https://www.nds.rub.de/research/publications/systematic-fuzzing-and-testing-tls-libraries)).
- **Modifiable Variables** attach a chain of modifications to a basic value that is applied when getters read the value, *after or before* the original value is determined; examples include integer add/sub/mul/shift/xor/swapEndian, byte-array insert/append/prepend/delete/duplicate/shuffle/xor, and explicit-value replacement. The README's Heartbleed example explicitly sets a heartbeat `payloadLength` to 20000 via an `integerExplicitValueModification`, while `<computations/>` remains in the workflow for key-exchange computations ([TLS-Attacker README](https://github.com/tls-attacker/TLS-Attacker#modifiable-variables), [ModifiableVariable README](https://github.com/tls-attacker/ModifiableVariable)).
- Modifiable Variables serialize to JSON with `@type` discriminators and a published schema, e.g. `{"@type":"ModifiableInteger","modifications":[{"@type":"IntegerAddModification","summand":960}],"originalValue":...}` ([ModifiableVariable JSON section](https://github.com/tls-attacker/ModifiableVariable#modifiable-variables-in-json)). This is the closest prior art to Wire's `pin` operator and to a JSON mutation representation an LLM can read/author.
- Important nuance: TLS-Attacker's model wraps computed protocol fields, so a modification can intentionally *lie* about a derived length/checksum without preventing the rest of the message from being computed correctly; Wire's `pin` should mirror this "computed truth vs. wire lie" separation explicitly.

### Radamsa heuristics

- Radamsa is black-box and heuristic: mutations include ASCII string badness, byte drop/flip/insert/repeat/perm/inc/dec/random, sequence repeat/delete, line delete/duplicate/swap/insert/replace, tree-ish bracket-region delete/duplicate/swap/stutter, UTF-8 widen/insert, textual number mutation, XML mutation, and fuse/jump mutations that combine samples; patterns are single mutation, possibly-many, or burst ([mutations.scm](https://gitlab.com/akihe/radamsa/-/raw/develop/rad/mutations.scm), [patterns.scm](https://gitlab.com/akihe/radamsa/-/raw/develop/rad/patterns.scm)).
- Reproducibility is explicit: `-s/--seed` makes outputs deterministic given same samples/args, `-M/--meta` writes seed plus one metadata line per testcase, `-l` lists available mutations/patterns/generators, `-n` controls count; the README notes `--seed 4` consistently produces the same output ([manual](https://gitlab.com/akihe/radamsa/-/raw/develop/doc/radamsa.1), [README](https://gitlab.com/akihe/radamsa/-/raw/develop/README.md)).
- Its "burst" and "many" patterns (applying multiple mutations near each other) anticipate Wire's seeded strategy stacks; its heuristics also include classic boundary-ish counts like 127/128/255/256/32767/32768/65535/65536 in ASCII-count mutation ([mutations.scm](https://gitlab.com/akihe/radamsa/-/raw/develop/rad/mutations.scm)).

### libFuzzer and honggfuzz mutators

- **libFuzzer** default mutators: EraseBytes, InsertByte, InsertRepeatedBytes, ChangeByte, ChangeBit, ShuffleBytes, ChangeASCIIInt, ChangeBinInt, CopyPart, CrossOver, manual dictionary, persistent auto dictionary, and optional compared-value (`CMP`) dictionary mutator; each mutation's name is tracked and printed as an `MS:` sequence ([FuzzerMutate.cpp](https://github.com/llvm/llvm-project/blob/main/compiler-rt/lib/fuzzer/FuzzerMutate.cpp)). `ChangeASCIIInteger` performs +1/-1, /2, *2, or random, and `ChangeBinaryInteger` adds small deltas/negates and sometimes sets the value to the input `Size` with optional byte swap — a cheap "length guess" heuristic ([FuzzerMutate.cpp](https://github.com/llvm/llvm-project/blob/main/compiler-rt/lib/fuzzer/FuzzerMutate.cpp)).
- **honggfuzz** has a broad named mutator set including shrink/expand, bit flips, byte arithmetic, add/sub, memory set/clear/swap/copy, block move/repeat/swap, chunk shuffle, interesting-values table, ASCII number changes, magic-value table (1/2/4/8-byte BE/LE), dictionaries, CmpSolve/gradient-CMP, splice/crossover, TLV mutation, token shuffle, punctuation, and a havoc mode that stacks 16–128 simple mutations ([mangle.c](https://github.com/google/honggfuzz/blob/master/mangle.c)). Its `BlockRepeat` has a 1/16 chance to repeat a block 16–256 times, explicitly "useful for buffer overflows"; its `TlvMutate` scans for likely length fields and tries 0, 1, 0x7f, 0x80, 0xff, exact remaining, off-by-one, and double — direct prior art for Wire's `length_lies` and `boundary` ([mangle.c](https://github.com/google/honggfuzz/blob/master/mangle.c)).
- honggfuzz crash filenames encode signal, PC, stack hash, address, and instruction, which is useful prior art for grouping results deterministically ([USAGE.md](https://github.com/google/honggfuzz/blob/master/docs/USAGE.md)).

### LibAFL mutator traits and Nautilus/Gramatron ports

- LibAFL is a Rust fuzzing library whose core `Mutator<I,S>` trait takes `&mut self, state, input` and returns `MutationResult::{Mutated, Skipped}`; mutators can be composed as tuples/vectors in order, wrapped in scheduled mutators, and implemented over arbitrary input types (not just byte buffers) ([mutators/mod.rs](https://github.com/AFLplusplus/LibAFL/blob/main/crates/libafl/src/mutators/mod.rs), [LibAFL README](https://github.com/AFLplusplus/LibAFL)).
- LibAFL ships mutators for scheduled mutation, havoc, numeric mutators, encoded mutations, token mutations, MOpt, replication/Grimoire, mapping (mutating sub-parts of complex inputs), plus built-in `nautilus` and `gramatron` modules gated by features (`nautilus.rs`, `gramatron.rs`); its `MultiMutator` trait returns a vector of mutated inputs up to a max count ([mutators/mod.rs](https://github.com/AFLplusplus/LibAFL/blob/main/crates/libafl/src/mutators/mod.rs), [nautilus.rs](https://github.com/AFLplusplus/LibAFL/blob/main/crates/libafl/src/mutators/nautilus.rs), [gramatron.rs](https://github.com/AFLplusplus/LibAFL/blob/main/crates/libafl/src/mutators/gramatron.rs)).
- LibAFL's CCS'22 paper describes composable fuzzer components and supports structured/AST-like inputs as a first-class extension point ([paper PDF](https://www.s3.eurecom.fr/docs/ccs22_fioraldi.pdf), [README](https://github.com/AFLplusplus/LibAFL)). For a Rust project like Wire, LibAFL's separation of `Mutator`, `Generator`, and `Input` types is a useful API model even if Wire ships its own engine.

### TaintScope and checksum-aware fuzzing

- TaintScope (IEEE S&P 2010) is the canonical checksum-aware directed fuzzing system: it identifies checksum fields in inputs, locates checksum-based checks via branch profiling/dynamic taint analysis, bypasses those checks via control-flow alteration, and repairs checksum values using combined concrete and symbolic execution; it reports 27 previously unknown vulnerabilities across real applications ([DOI](https://doi.org/10.1109/SP.2010.37), [OpenAlex record/abstract](https://openalex.org/W1976878954)).
- The modern lightweight alternatives to taint/symbolic checksum solving are: (a) RedQueen/CmpLog comparison observation ([RedQueen](https://www.ndss-symposium.org/ndss-paper/redqueen-fuzzing-with-input-to-state-correspondence/), [CmpLog](https://github.com/AFLplusplus/AFLplusplus/blob/stable/instrumentation/README.cmplog.md)); (b) model/template-driven fixup (LPM post-processing, [README](https://github.com/google/libprotobuf-mutator#mutation-post-processing-experimental); FormatFuzzer template checksum calls, [README](https://github.com/uds-se/FormatFuzzer)); (c) automatic inference/patching in a structured-format fuzzer (WEIZZ's QEMU tracer checksum patching, [repo](https://github.com/andreafioraldi/weizz-fuzzer)); and (d) computed-then-modify field abstractions that keep derived values valid unless explicitly overridden (TLS-Attacker Modifiable Variables, [README](https://github.com/tls-attacker/ModifiableVariable)).
- Design implication for Wire: every mutation needs a declared **fixup policy**. Recompute by default; allow `pin`/hold to preserve a deliberate lie; and keep fixups deterministic and separate from mutation randomness (matching LPM's deterministic post-processor requirement and AFL++'s "do not make random changes" `post_process` guidance, [custom_mutators.md](https://github.com/AFLplusplus/AFLplusplus/blob/stable/docs/custom_mutators.md)).

### Boundary / interesting-value tables

- AFL's `config.h` defines width-specific interesting arrays: 8-bit `{-128,-1,0,1,16,32,64,100,127}`, 16-bit `{-32768,-129,128,255,256,512,1000,1024,4096,32767}`, and 32-bit `{-2147483648,-100663046,-32769,32768,65535,65536,100663045,2139095040,2147483647}` with comments about signed/unsigned overflow and common buffer sizes ([config.h](https://github.com/AFLplusplus/AFLplusplus/blob/stable/include/config.h)). AFL applies these in deterministic `STAGE_INTEREST8/16/32` stages before havoc ([afl-fuzz.c](https://github.com/aflsmart/aflsmart/blob/master/afl-fuzz.c)).
- honggfuzz's magic table similarly enumerates endian-aware 1/2/4/8-byte boundary values, and its separate `interestingVals` table contains 0,1,0x7f,0x80,0xff, 16-bit 0x7fff/0x8000/0xffff/1/0, 32-bit 0x7fffffff/0x80000000/0xffffffff/1/0, and 64-bit analogues ([mangle.c](https://github.com/google/honggfuzz/blob/master/mangle.c)).
- libFuzzer's binary integer mutation explores ±1..±10 deltas, negation, byte-swap, and setting the value to input size; its ASCII integer mutation uses ±1, ×2, ÷2, random ([FuzzerMutate.cpp](https://github.com/llvm/llvm-project/blob/main/compiler-rt/lib/fuzzer/FuzzerMutate.cpp)). FormatFuzzer mines known-good constants from template comparisons and occasionally emits an "evil" value ([README](https://github.com/uds-se/FormatFuzzer#creating-and-customizing-binary-templates)). These tables should be typed by field width/endianness and exposed by name in Wire Cases (`boundary` with `width`/`encoding`).

### Agent/LLM legibility and protocol prior art

- ChatAFL ("Large Language Model guided Protocol Fuzzing", NDSS 2024) uses an LLM's knowledge of human-readable protocol specs (RFCs) to construct grammars for each message type and mutate or predict the next message sequence; it substantially improved state/code coverage over AFLNet/NSFuzz and found nine previously unknown vulnerabilities ([DOI](https://doi.org/10.14722/ndss.2024.24556), [OpenAlex abstract](https://openalex.org/works?search=ChatAFL%20large%20language%20model%20guided%20protocol%20fuzzer&select=title,abstract_inverted_index,publication_year,doi)).
- Legibility patterns worth copying: stable operator names and typed parameters; path addressing into a dissected tree (not raw offsets); explicit derivation/lineage (`seed -> mutation chain`); human-readable `reason`/`description` fields; canonical serialization that round-trips; and grouped results with comparison/coverage evidence. Fuzzilli's `.history`, TLS-Attacker's JSON modification schema, ModifiableVariable's JSON schema, AFL++'s `describe`/`introspection`, Radamsa's `-M` metadata, and FormatFuzzer's decision files all show partial versions of this ([Fuzzilli](https://github.com/googleprojectzero/fuzzilli/blob/main/Docs/HowFuzzilliWorks.md), [ModifiableVariable](https://github.com/tls-attacker/ModifiableVariable#modifiable-variables-in-json), [AFL++](https://github.com/AFLplusplus/AFLplusplus/blob/stable/docs/custom_mutators.md), [Radamsa](https://gitlab.com/akihe/radamsa/-/raw/develop/doc/radamsa.1), [FormatFuzzer](https://github.com/uds-se/FormatFuzzer#decision-files)).

---

## Operator set Wire should ship

| Operator | Rationale | Evidence |
|---|---|---|
| `set` | Direct typed assignment of a field/option/dictionary value; the simplest legible mutation and basis for dictionary/CmpLog values. | TLS-Attacker explicit-value modifications ([README](https://github.com/tls-attacker/TLS-Attacker#modifiable-variables)); libprotobuf field mutate ([mutator.cc](https://github.com/google/libprotobuf-mutator/blob/master/src/mutator.cc)); AFL/libFuzzer dictionary/cmp-value mutation ([FuzzerMutate.cpp](https://github.com/llvm/llvm-project/blob/main/compiler-rt/lib/fuzzer/FuzzerMutate.cpp)). |
| `pin` | Assign a value to a *computed/derived* field (length, checksum, count, MAC) after computation, creating a deliberate lie while the rest of the packet remains structurally constructed. | TLS-Attacker Modifiable Variables apply modifications on getter after value computed, Heartbleed `payloadLength=20000` ([README](https://github.com/tls-attacker/TLS-Attacker#modifiable-variables)); honggfuzz TLV length mutations (remaining, remaining+1, double) ([mangle.c](https://github.com/google/honggfuzz/blob/master/mangle.c)); TaintScope checksum checks ([DOI](https://doi.org/10.1109/SP.2010.37)). |
| `flip_bits` | Cheap, low-level perturbation; useful inside valid structure after grammar-aware targeting, and essential for flags/reserved bits. Pair with context-aware fixups so it does not only hit early parser rejects. | libprotobuf default integer mutation is a single bit flip ([mutator.cc](https://github.com/google/libprotobuf-mutator/blob/master/src/mutator.cc)); libFuzzer `ChangeBit` ([FuzzerMutate.cpp](https://github.com/llvm/llvm-project/blob/main/compiler-rt/lib/fuzzer/FuzzerMutate.cpp)); honggfuzz `MANGLE_BIT` ([mangle.c](https://github.com/google/honggfuzz/blob/master/mangle.c)); Nautilus motivation that bit flips mostly exercise error paths ([NDSS 2019](https://www.ndss-symposium.org/ndss-paper/nautilus-fishing-for-deep-bugs-with-grammars/)). |
| `boundary` | Width- and endianness-aware edge values trigger integer overflow/underflow, allocation, and length-check bugs far more reliably than random bytes. | AFL `INTERESTING_8/16/32` tables ([config.h](https://github.com/AFLplusplus/AFLplusplus/blob/stable/include/config.h)); honggfuzz magic/interesting tables ([mangle.c](https://github.com/google/honggfuzz/blob/master/mangle.c)); Radamsa ASCII-count set 127/128/255/256/32767/32768/65535/65536 ([mutations.scm](https://gitlab.com/akihe/radamsa/-/raw/develop/rad/mutations.scm)); libFuzzer size/negate/bswap integer mutation ([FuzzerMutate.cpp](https://github.com/llvm/llvm-project/blob/main/compiler-rt/lib/fuzzer/FuzzerMutate.cpp)). |
| `extend` | Grow a payload/list/frame to exercise bounds, missing terminators, and parser assumptions; extension must be paired with length fixup or intentional pin. | libFuzzer `InsertRepeatedBytes` and `InsertPartOf` ([FuzzerMutate.cpp](https://github.com/llvm/llvm-project/blob/main/compiler-rt/lib/fuzzer/FuzzerMutate.cpp)); honggfuzz `Expand`/`BlockRepeat`/`Resize` ([mangle.c](https://github.com/google/honggfuzz/blob/master/mangle.c)); LPM repeated-field add/clone ([mutator.cc](https://github.com/google/libprotobuf-mutator/blob/master/src/mutator.cc)). |
| `truncate` | Remove tails/chunks/elements to test short reads, missing required fields, and boundary conditions; structure-aware deletion preserves a valid prefix where byte trimming may not. | libFuzzer `EraseBytes` ([FuzzerMutate.cpp](https://github.com/llvm/llvm-project/blob/main/compiler-rt/lib/fuzzer/FuzzerMutate.cpp)); honggfuzz `Shrink` ([mangle.c](https://github.com/google/honggfuzz/blob/master/mangle.c)); AFLSmart chunk delete ([afl-fuzz.c](https://github.com/aflsmart/aflsmart/blob/master/afl-fuzz.c)); Gramatron random truncates terminal sequence before regeneration ([LibAFL port](https://github.com/AFLplusplus/LibAFL/blob/main/crates/libafl/src/mutators/gramatron.rs)). |
| `repeat` | "Option storm"/amplification: repeat a valid option, header, extension, or chunk N times to test state accumulation, allocation, duplicate handling, and parser limits. Must be bounded (Wire count/byte caps) to avoid DoS. | honggfuzz `BlockRepeat` repeats a block 16–256 times (1/16 chance) for buffer overflows ([mangle.c](https://github.com/google/honggfuzz/blob/master/mangle.c)); Gramatron recursion mutation repeats a state feature ([LibAFL port](https://github.com/AFLplusplus/LibAFL/blob/main/crates/libafl/src/mutators/gramatron.rs), [paper](https://doi.org/10.1145/3460319.3464814)); Radamsa sequence repeat up to 1024 ([mutations.scm](https://gitlab.com/akihe/radamsa/-/raw/develop/rad/mutations.scm)); LPM repeated-field clone ([mutator.cc](https://github.com/google/libprotobuf-mutator/blob/master/src/mutator.cc)). |
| `reorder` | Reorder fields/options/chunks to test parsers that assume order or mishandle duplicates/interleaving while keeping the same set of valid elements. | honggfuzz `BlockSwap`, `ChunkShuffle`, `TokenShuffle` ([mangle.c](https://github.com/google/honggfuzz/blob/master/mangle.c)); Radamsa line swap/perm and byte perm ([mutations.scm](https://gitlab.com/akihe/radamsa/-/raw/develop/rad/mutations.scm)); Nautilus/Gramatron/subtree splice preserve grammar structure while moving subtrees ([Nautilus](https://github.com/nautilus-fuzz/nautilus), [LibAFL](https://github.com/AFLplusplus/LibAFL/blob/main/crates/libafl/src/mutators/nautilus.rs)). |
| `drop_layer` | Remove a whole layer/chunk/extension/option to reach fallback paths, optional-feature parsers, and state-machine errors; cleaner than deleting bytes that break outer framing. | AFLSmart chunk delete ([afl-fuzz.c](https://github.com/aflsmart/aflsmart/blob/master/afl-fuzz.c)); libprotobuf field delete ([mutator.cc](https://github.com/google/libprotobuf-mutator/blob/master/src/mutator.cc)); TLS-Attacker workflow traces can omit/alter actions and messages ([README](https://github.com/tls-attacker/TLS-Attacker)); Fuzzilli minimization removes instructions while preserving coverage ([HowFuzzilliWorks](https://github.com/googleprojectzero/fuzzilli/blob/main/Docs/HowFuzzilliWorks.md)). |
| `splice` | Copy a layer/subtree/field-set from another corpus case into the target; combines independently discovered features while staying structurally valid. | Nautilus splice from corpus chunks ([LibAFL port](https://github.com/AFLplusplus/LibAFL/blob/main/crates/libafl/src/mutators/nautilus.rs), [NDSS 2019](https://www.ndss-symposium.org/ndss-paper/nautilus-fishing-for-deep-bugs-with-grammars/)); Gramatron splice at matching automaton states ([LibAFL port](https://github.com/AFLplusplus/LibAFL/blob/main/crates/libafl/src/mutators/gramatron.rs)); AFLSmart chunk splice/adopt-child ([afl-fuzz.c](https://github.com/aflsmart/aflsmart/blob/master/afl-fuzz.c)); Fuzzilli `SpliceMutator` ([HowFuzzilliWorks](https://github.com/googleprojectzero/fuzzilli/blob/main/Docs/HowFuzzilliWorks.md)); LPM Copy/Clone between messages ([mutator.cc](https://github.com/google/libprotobuf-mutator/blob/master/src/mutator.cc)). |
| `fixup` (post-pass, paired with every mutation) | Recompute derived fields after mutation unless explicitly pinned; separating recompute vs. lie is the main determinant of whether a mutation reaches deep parser logic or dies at a checksum/length check. | LPM deterministic `PostProcessorRegistration` for constraints/checksums ([README](https://github.com/google/libprotobuf-mutator#mutation-post-processing-experimental)); FormatFuzzer template checksums and valid generators ([README](https://github.com/uds-se/FormatFuzzer)); RedQueen/CmpLog comparison solving ([RedQueen](https://www.ndss-symposium.org/ndss-paper/redqueen-fuzzing-with-input-to-state-correspondence/), [CmpLog](https://github.com/AFLplusplus/AFLplusplus/blob/stable/instrumentation/README.cmplog.md)); WEIZZ QEMU checksum patching ([repo](https://github.com/andreafioraldi/weizz-fuzzer)); TLS-Attacker computed-then-modify fields ([README](https://github.com/tls-attacker/TLS-Attacker#modifiable-variables)); TaintScope checksum repair ([DOI](https://doi.org/10.1109/SP.2010.37)). |

---

## Case/mutation representation recommendation

Represent a Case as **canonical, path-addressed, declarative JSON** with an explicit mutation seed, ordered mutations, explicit fixup policy, and lineage. Keep strategy presets (`length_lies`, `option_storm`, `chain_depth`, `frag_overlap`) as *expanders* that compile to the same canonical mutation list, recording the strategy label separately for grouping/analytics. This preserves replay even if a preset's heuristics change later.

Design rules:

- **Address by dissected path, never byte offset.** Paths like `ipv4.total_length` or `http2.frames[0].settings` are readable and stable across packet edits; use `splice.from_case`/`from_path` for cross-case layer splicing.
- **Separate computed truth from wire lie.** Each derived field has a `fixups` entry with policy `recompute`, `keep_pinned`, or `recompute_unless_pinned`; `pin` explicitly prevents recomputation. This mirrors TLS-Attacker's Modifiable Variable semantics and LPM's deterministic post-processor ([TLS-Attacker](https://github.com/tls-attacker/TLS-Attacker#modifiable-variables), [LPM](https://github.com/google/libprotobuf-mutator#mutation-post-processing-experimental)).
- **Apply mutations in listed order, fixups at a declared stage.** Include a `"when"` (`"after_each_mutation"` vs `"before_serialize"`) so a pin can be applied after recomputation, or a mutation can operate on a recomputed field.
- **Make counts explicit.** Store `planned_count` (computed before expansion from strategy parameters) and the basis/limits used (`count_basis`, `caps`); do not expand seeds into files until the count is known. This matches `fuzz_count()`/`-n` planning in AFL++/Radamsa ([custom_mutators.md](https://github.com/AFLplusplus/AFLplusplus/blob/stable/docs/custom_mutators.md), [radamsa manual](https://gitlab.com/akihe/radamsa/-/raw/develop/doc/radamsa.1)).
- **Include a human/LLM `reason` per mutation.** The LLM can author intent in natural language while the engine executes only typed operators; this is the mutation analogue of ChatAFL's spec-informed message mutation ([ChatAFL](https://doi.org/10.14722/ndss.2024.24556)).
- **Emit results separately, grouped by `case_id`/strategy/op/path and outcome class** (parse reject, accepted, deep coverage gain, crash/timeout), with a stable crash signature. Fuzzilli's `.history`, AFL++ `introspection`, and honggfuzz's structured crash filenames are prior art for preserving how a case was produced ([Fuzzilli](https://github.com/googleprojectzero/fuzzilli/blob/main/Docs/HowFuzzilliWorks.md), [AFL++](https://github.com/AFLplusplus/AFLplusplus/blob/stable/docs/custom_mutators.md), [honggfuzz](https://github.com/google/honggfuzz/blob/master/docs/USAGE.md)).

Example Case:

```json
{
  "schema": "wire.case.v1",
  "id": "case:length_lies:http2:0x9f3a5c17",
  "strategy": "length_lies",
  "mutation_seed": "0x9f3a5c17",
  "planned_count": 24,
  "count_basis": {
    "variant_paths": 2,
    "boundary_values": 3,
    "op_variants": 4,
    "cap": 24
  },
  "base": {
    "kind": "seed",
    "id": "seed:http2_post_with_body",
    "sha256": "6e3f5a1c0b9d4e2f7a8c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7b8c9d0e1f2a",
    "stack": ["eth", "ipv4", "tcp", "tls", "http2"]
  },
  "mutations": [
    {
      "op": "pin",
      "path": "ipv4.total_length",
      "value": "computed+16",
      "when": "before_serialize",
      "reason": "claim 16 more bytes than the real datagram to expose trailing-data handling"
    },
    {
      "op": "extend",
      "path": "http2.frames[0].payload",
      "bytes_hex": "00000000000000ff",
      "reason": "give the parser trailing bytes that the pinned length now claims"
    },
    {
      "op": "boundary",
      "path": "http2.frames[1].length",
      "width": 24,
      "encoding": "big",
      "value": "max",
      "reason": "3-byte frame length boundary"
    },
    {
      "op": "repeat",
      "path": "http2.frames[0].settings",
      "times": 8,
      "max_bytes": 4096,
      "reason": "option/setting storm"
    },
    {
      "op": "splice",
      "from_case": "seed:http2_rst_stream",
      "from_path": "http2.frames[0]",
      "to_path": "http2.frames[2]",
      "reason": "inject a valid frame from another case"
    },
    {
      "op": "reorder",
      "path": "http2.frames[1].headers",
      "order": [1, 0, 1],
      "reason": "duplicate and reorder header fields"
    },
    {
      "op": "drop_layer",
      "path": "http2.frames[0].hpack.blocks[1]",
      "reason": "remove an optional header block"
    },
    {
      "op": "flip_bits",
      "path": "http2.frames[2].flags",
      "mask": "0x08",
      "reason": "toggle PADDED flag"
    },
    {
      "op": "set",
      "path": "http2.frames[2].type",
      "value": "0x00",
      "encoding": "u8",
      "reason": "reinterpret spliced frame as DATA"
    }
  ],
  "fixups": [
    {
      "path": "ipv4.header_checksum",
      "policy": "recompute",
      "when": "before_serialize"
    },
    {
      "path": "tcp.checksum",
      "policy": "recompute",
      "when": "before_serialize"
    },
    {
      "path": "ipv4.total_length",
      "policy": "keep_pinned",
      "when": "before_serialize"
    },
    {
      "path": "http2.frames[*].length",
      "policy": "recompute_unless_pinned",
      "when": "before_serialize"
    }
  ],
  "lineage": {
    "parent": "seed:http2_post_with_body",
    "history": [
      {"op": "pin", "path": "ipv4.total_length"},
      {"op": "extend", "path": "http2.frames[0].payload"}
    ]
  },
  "author": "llm",
  "notes": "length_lies variant; keep IPv4 checksum recomputed but total_length pinned"
}
```

Canonicalization should preserve order semantics, deduplicate identical no-op entries before hashing a Case, and reject/report malformed paths with structured diagnostics so an LLM can repair them.

Recommended result envelope (separate file/stream, keyed by case id):

```json
{
  "schema": "wire.result.v1",
  "case_id": "case:length_lies:http2:0x9f3a5c17",
  "base_id": "seed:http2_post_with_body",
  "strategy": "length_lies",
  "execution": {"seed": "0x9f3a5c17", "exit": "ok", "elapsed_ms": 12},
  "outcome": {"class": "deep_reach", "parse_ok": true, "coverage_delta": 17},
  "group": "length_lies/ipv4.total_length/pin",
  "crash": null
}
```

---

## Open questions

1. **Fixup policy inference for arbitrary protocols.** When a static dissector lacks derived-field annotations, can Wire infer lengths/checksums from comparison feedback (Redqueen/CmpLog) or WEIZZ-style byte-comparison tags ([WEIZZ](https://github.com/andreafioraldi/weizz-fuzzer), [CmpLog](https://github.com/AFLplusplus/AFLplusplus/blob/stable/instrumentation/README.cmplog.md)), and how should it propose a fixup to the LLM without silently weakening the lie?
2. **Stateful/encrypted protocols.** TLS 1.3/QUIC/HTTP/3 mutate inside encrypted or authenticated state; how much of the session state must be re-derived after a `pin`/`splice`? ChatAFL's LLM-driven message-sequence prediction is one answer at the message level ([ChatAFL](https://doi.org/10.14722/ndss.2024.24556)); protocol-aware stateful fuzzers may be needed for Wire's network cases.
3. **Preset stability vs. evolution.** If strategy presets (`length_lies`, `option_storm`, etc.) are defined in code, should a stored Case contain the fully expanded canonical ops (recommended for replay) or a preset name + seed (smaller and more LLM-friendly)? A hybrid with preset version + canonical ops + `reason` is likely, but needs schema/versioning rules.
4. **Counts and combinatorial explosions.** `planned_count` before expansion is useful for budgeting, but strategies like `repeat`/`extend`/`boundary` across many paths can explode; what caps and sampling policy should be encoded in the Case so an LLM can request "up to N" deterministically?
5. **Structure-aware minimization.** Byte trimming destroys structure; how should Wire minimize a Case while preserving fixups and pin semantics? Delta-debugging on the op list (Fuzzilli-style minimizer, [HowFuzzilliWorks](https://github.com/googleprojectzero/fuzzilli/blob/main/Docs/HowFuzzilliWorks.md), and AFL++ custom trimming, [custom_mutators.md](https://github.com/AFLplusplus/AFLplusplus/blob/stable/docs/custom_mutators.md)) is the likely path, but `pin`/`splice` removal semantics need tests.
6. **LLM authoring ergonomics and evaluation.** Which path syntax, error format, and operator vocabulary produce the highest correct-authoring rate by an LLM? Do `reason` fields improve diagnostics/coverage, and how should results be grouped (by op, path, strategy, outcome) so the LLM can learn which operators moved depth rather than just which inputs crashed?
7. **Boundary table completeness.** AFL/honggfuzz/libFuzzer tables overlap but differ (endianness, floats, 24-bit fields, UTF/string terminators); should Wire expose protocol-specific boundary presets (e.g., TLS record 14-bit length, QUIC varint 62-bit max) in addition to generic width tables? Sources: [AFL config.h](https://github.com/AFLplusplus/AFLplusplus/blob/stable/include/config.h), [honggfuzz mangle.c](https://github.com/google/honggfuzz/blob/master/mangle.c), [libFuzzer FuzzerMutate.cpp](https://github.com/llvm/llvm-project/blob/main/compiler-rt/lib/fuzzer/FuzzerMutate.cpp).
