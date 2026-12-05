# Agent guide

MkvBlockCipher is a .NET library (`net10.0`) for the MKV block cipher: `Mkv128` and `Mkv256` blocks, with block, CBC (including ciphertext stealing), CTR and CTR-then-HMAC modes, CMAC on both block sizes, GCM (`Mkv128` only) with segmented streams, GMAC (`Mkv128` only), CCM (`Mkv128` only), MKV key wrap (KW and KWP, `Mkv128` only), and XTS (`Mkv128` only). Correctness is the bar: a change is right when every engine still produces the reference outputs, and the default engine stays constant-time. The repository is licensed for viewing only (`LICENSE`): never describe it as open source.

Public types, all in `src/MkvBlockCipher/`:

| Type | Role |
| --- | --- |
| `MkvCipher` | Block, CBC (PKCS#7, unpadded or ciphertext stealing), CTR and key wrap (KW, KWP) operations for one key |
| `MkvCtrHmac` | CTR then HMAC-SHA256 with associated data, 32-byte key and tag |
| `MkvXts` | IEEE 1619 XTS over one data unit, 32- or 64-byte key (data half and tweak half), `Mkv128` only |
| `MkvGcm` | GCM (SP 800-38D) over MKV-128: 16, 24 or 32-byte key, 12-byte nonce, 12 to 16-byte tag, `Mkv128` only. Also `EncryptSegment` and `DecryptSegment` for STREAM segments |
| `MkvGcmStreaming` | Static segmented streams over `MkvGcm` (STREAM construction, ePrint 2015/189): `Stream` in and out, sync and async, segments of 16 bytes to 16 MiB. `Mkv128` only, through `MkvGcm` |
| `MkvCcm` | CCM (SP 800-38C) over MKV-128: 16, 24 or 32-byte key, 7 to 13-byte nonce, 4 to 16-byte even tag, `Mkv128` only |
| `MkvCmac` | CMAC (SP 800-38B) over either block size: the `MkvCipher` key lengths, 8-byte to block-size tag, `ComputeTag` and `VerifyTag`, no nonce. Rb 0x425 for `Mkv256` is this project's choice |
| `MkvGmac` | GMAC (SP 800-38D) over MKV-128: `MkvGcm` with an empty plaintext, 16, 24 or 32-byte key, 12-byte nonce, 12 to 16-byte tag, `ComputeTag` and `VerifyTag`, `Mkv128` only |
| `MkvBlockSize` | `Mkv128` (16-byte block) or `Mkv256` (32-byte block) |
| `MkvRevision` | `Rev2024` (earlier draft) or `Rev2025` (default) |
| `MkvEngine` | `ConstantTime` (default) or `VariableTime` (table lookups, timing depends on data) |

## Documents

| Document | Read it when | Update it when |
| --- | --- | --- |
| `docs/algorithm.md` | before touching anything in `Primitives/` or a round kernel: the algorithm, tables and test vectors | the algorithm, a table or a test vector changes |
| `docs/security.md` | before touching an engine, a mode or key handling: constant-time design, mode rules, limits | an engine or S-box path changes, or its verification status changes |
| `docs/benchmarks.md` | before a performance change: how to run and read the numbers | benchmark numbers change |
| `docs/file-systems.md` | before designing file or disk encryption on this library | a mode is added or a cited system changes |
| `docs/phase-plan.md` | before starting a change that follows an earlier review or run: the remaining changes and the open items register | an item opens or closes, or a change ships |
| `README.md` | for the public API, engines and the script list | the public API, scripts or CI change |
| `DISCLAIMER.md` | before writing about MKV sources, accuracy or ownership | the non-affiliation, warranty or liability wording changes |

Some facts are copied across files and must change together:

- Benchmark numbers: `docs/benchmarks.md` and the README Benchmarks section. Only `docs/benchmarks.md` notes that the numbers predate the current kernels.
- AVX-512 engine status: README Engines, the README CI paragraph, `docs/security.md` and the Correctness rules below.
- Rev2025 vectors: `docs/algorithm.md`, `Rev2025Vectors.cs`, `samples/MkvBlockCipher.AotSmoke/Program.cs`.
- Target framework: `Directory.Build.props`, `global.json` (the SDK must support it), the SourceLink and `coverlet.MTP` majors in `Directory.Packages.props`, the ".NET 10" knob comment in the `test-sde` scripts, the README Installation section and the intro of this file.
- Disclaimer wording: `DISCLAIMER.md`, the `LICENSE` "No warranty or liability" section and the README "About this implementation" section.

## Correctness rules

- `docs/algorithm.md` is the reference for the algorithm and describes it as implemented. An algorithm change updates it in the same commit; code and doc disagreeing is a bug.
- Expected values that come from reference material never change to make a test pass: the Rev2025 ciphertexts, RK[1] prefixes and the one sourced last round key, and all Rev2024 data. Values this project computed (the other Rev2025 last round keys, the CTR-HMAC frozen vector) may change, with the reason in the commit.
- A new engine goes into both `EngineFactory.Create` and `EngineFactory.AllSupported`. Parity against `ScalarEngine` (`EngineParityTests`) is what covers every engine class. Known-answer tests reach `ScalarEngine`, `TableEngine` and the `ConstantTime` engine that `Create` picks on the host; other SIMD engines rely on parity.
- Tests skip engines the host cannot run (AVX-512, ARM64), so a green local run proves nothing for them. The AVX-512 engine has run on AVX-512 hardware in CI, first on an Intel Xeon Platinum 8370C, and runs there whenever a runner supports the engine, meaning AVX-512F, BW, CD, DQ, VL and GFNI: the `default` Ubuntu leg probes the CPU, and a guard test fails the leg if the probe and the runtime disagree. That coverage is opportunistic; `scripts/test-sde` is the deterministic path and runs the tests under Intel SDE by hand. CI fails the ARM64 leg if its ARM64 tests do not run.
- Official AES vectors from NIST, IEEE 1619 and RFCs never change to make a test pass. Frozen MKV mode vectors are project-computed and may change with the reason in the commit. The GCM streaming vector is the exception: it changes only with a format fix or an algorithm change, and either change is breaking and needs a major version.

## Constant-time and performance rules

- `ConstantTime` paths, engines and modes never branch on or index memory by secret data: keys, round keys, H, tweaks, CMAC subkeys, block state, tags and unwrapped key bytes. Branches test CPU flags or public values (lengths, block counts, revision, layer direction). `TableEngine` is the only variable-time engine; it backs `MkvEngine.VariableTime` and nothing else.
- No heap allocation in round loops or span paths: scratch is `stackalloc` per call; tables are `static ReadOnlySpan<byte>` properties over constant data, or `static readonly` fields built once. The `byte[]` overloads allocate their result, and `DecryptCbc` also a scratch buffer of the ciphertext length, and `DecryptKeyWrapPadded` a scratch buffer of the ciphertext length minus 8, because the integrity check runs after unwrap. `MkvCtrHmac` is the one exception to the span-path rule: a call rents a pooled `IncrementalHash`, and the pool allocates only when concurrent calls outgrow it, so a warm single-threaded call allocates nothing. `MkvGcmStreaming` is a second exception: each call allocates at least two pinned buffers, zeroed before it returns, and its async overloads can allocate more through the async state machine.
- In encryption and decryption, virtual dispatch through `BlockEngine` happens at most once per block or batch, never per round; engine classes are sealed. The key schedule is the exception: it calls `engine.Round` 4R times, once per key.
- Nothing enforces these rules but review: no analyzer or test checks allocation, dispatch or timing.
- Measure before and after a performance change (`scripts/bench`); the benchmark project refuses non-optimized builds.

## API shape

- The public API of the core types is synchronous and span-based, with no async member. An async member would need `Memory<T>` and a state machine, which breaks the no-allocation rule, and it buys no scalability: no mainstream crypto library offers async for in-memory operations, only for work that waits on I/O. Do not add one to a core type.
- Core types take and return spans, never `Stream` or `PipeReader`/`PipeWriter`. A caller loops over its own I/O and calls the span overloads, as `CryptoStream` and `CipherInputStream` exist to be avoided: they cannot carry AEAD, and they hide the final-block and authentication steps.
- `MkvGcmStreaming` is the one type that takes `Stream`, because it owns the segment read loop. It offers async overloads because it waits on I/O. Do not add a `Stream` subclass or `PipeReader`/`PipeWriter` overload.

## Legal wording

- For MKV reference material: describe sources only in general terms: "publicly available reference material" or "publicly announced information".
- For MKV reference material: never point at a specific existing document: no document number, title, URL or file name, in code, comments, tests, docs or commits. A bare generic abbreviation such as TCVN is fine.
- For MKV reference material: never commit reference documents.
- For MKV material, write as this project's interpretation, never as a restatement of a source: "this project interprets", "the implementation uses", "inferred from publicly available reference material". Never "the specification says", "the standard requires" or "as defined in".
- Never claim official status, conformance, compliance or certification for MKV code, values or revisions.
- Never attribute MKV content to a named body, agency, committee or person, including the algorithm's designers, beyond the general non-affiliation statement in `DISCLAIMER.md` and the README.
- Reference material enters the repository only as data an implementation needs (constants, test values), never as copied or closely paraphrased text.
- Public standards may be named and linked: NIST SPs, RFCs, IEEE 1619. Links go only to primary sources, plus Wikipedia as the one allowed secondary source: NIST CSRC and nvlpubs, RFC Editor, kernel.org, OpenZFS, cryptsetup, Microsoft Learn, Apple Platform Security, VeraCrypt, bcachefs.org, Wikipedia.

## Layout

- `src/MkvBlockCipher/`: public types at the root; `Kernels/` holds the engines (`ScalarEngine`, `TableEngine`, `X64/` with SSSE3, GFNI and AVX-512 paths, `Arm64/` with AdvSimd); `Modes/` holds CBC, CTR, CCM, CMAC, GCM and GHASH, key wrap, XTS, padding and CTR-HMAC key derivation; `Primitives/` holds tables, parameters and the key schedule.
- `tests/MkvBlockCipher.Tests/`: xUnit v3 on Microsoft.Testing.Platform, mirroring the source folders; reference values in `TestData/`.
- `benchmarks/MkvBlockCipher.Benchmarks/`: BenchmarkDotNet, Release only.
- `samples/MkvBlockCipher.AotSmoke/`: native AOT publish check.

## Commands

The SDK is pinned in `global.json`. Warnings are errors in every project (`Directory.Build.props`), and `.editorconfig` style is enforced in the build.

| Task | Command |
| --- | --- |
| Build | `scripts/build.sh [Debug\|Release]` |
| Test | `scripts/test.sh [Debug\|Release] [args]` |
| Lint | `scripts/lint.sh` (`dotnet format --verify-no-changes`) |
| Coverage | `scripts/coverage.sh [Debug\|Release]`, writes an HTML report under artifacts |
| Benchmarks | `scripts/bench.sh [--quick\|--cold\|--precise]` |
| Native AOT smoke | `scripts/aot-smoke.sh` |
| Tests under Intel SDE | `scripts/test-sde.sh` with `SDE_PATH` set |

Scripts come in `.sh` and `.ps1` pairs with the same arguments; change both together. Two known differences: `coverage.ps1` does not forward extra arguments, and `aot-smoke` publishes for linux-x64 in `.sh` and win-<arch> in `.ps1`.

CI in `.github/workflows/`: `build.yml` (Ubuntu, Windows, macOS), `test.yml` (test legs for default, scalar, GFNI-off, AVX2-off and AVX2-and-GFNI-off kernels plus ARM64 macOS, then coverage and AOT smoke jobs), `lint.yml`, and `release.yml` (packs on a `v*` tag).

## Dependencies

Versions live in `Directory.Packages.props`; `.github/dependabot.yml` opens the update PRs and its comments give the reason for each group and ignore rule.

- A package joins the first Dependabot group whose pattern matches it, so group order in `dependabot.yml` matters: `xunit-lockstep`, then `benchmarkdotnet`, then `nuget-minor-patch`.
- `xunit.v3` runs on Microsoft.Testing.Platform (the runner is set in `global.json`); do not add `Microsoft.NET.Test.Sdk` or the VSTest adapter. Its inner packages exact-pin each other, so reference only `xunit.v3`.
- `BenchmarkDotNet` has its own group because 0.x minors can break.
- Dependabot ignores the majors of `Microsoft.SourceLink.GitHub` and `coverlet.MTP`; move them by hand together with the SDK or target framework. For SourceLink this follows from its SDK-style versioning. For `coverlet.MTP` it is a precaution inferred from its nuspec, not a verified requirement.
- The target framework is set in `Directory.Build.props`; the `test-sde` scripts read it from there.

## Commits

Conventional commits (`feat:`, `fix:`, `perf:`, `docs:`, `test:`, `build:`, `ci:`, `chore:`), optional scope (`perf(arm64):`). English for code, comments, docs and commit messages. A performance change states its measured numbers in the body.
