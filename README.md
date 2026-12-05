# MkvBlockCipher ![GitHub Actions Workflow Status](https://img.shields.io/github/actions/workflow/status/vinhch/mkv-block-cipher-dotnet/test.yml?branch=main)

MkvBlockCipher is a .NET library for the MKV block cipher, with 128-bit and 256-bit blocks, CBC (padded, unpadded or ciphertext stealing) and CTR modes, an authenticated mode (CTR with HMAC-SHA256), CMAC (SP 800-38B message authentication, both block sizes), GCM (SP 800-38D authenticated encryption with segmented streams, 128-bit blocks only), GMAC (SP 800-38D message authentication, 128-bit blocks only), CCM (SP 800-38C authenticated encryption, 128-bit blocks only), MKV key wrap (KW and KWP, 128-bit blocks only), and XTS (IEEE 1619 sector encryption, 128-bit blocks only). The block cipher takes 128, 192 or 256-bit keys on 128-bit blocks and 256, 384 or 512-bit keys on 256-bit blocks; each mode type states its own key length in the [API reference](#api-reference).

This is an unofficial implementation and has not been audited. Read [DISCLAIMER.md](DISCLAIMER.md) and [docs/security.md](docs/security.md) before you protect data with it.

## Installation

The library targets `net10.0`. It is not published to nuget.org. Reference the project directly, or pack it and install the local package:

```bash
dotnet pack src/MkvBlockCipher/MkvBlockCipher.csproj -c Release
```

The `.nupkg` and `.snupkg` land in `src/MkvBlockCipher/bin/Release/`.

## Quick start

```csharp
using System.IO;
using System.Security.Cryptography;
using MkvBlockCipher;

byte[] key = RandomNumberGenerator.GetBytes(32);   // 32 bytes = 256 bits, valid for both block sizes
byte[] message = "hello"u8.ToArray();

using (var cipher = new MkvCipher(MkvBlockSize.Mkv128, key))
{
    // One block, no mode. Both spans must be BlockSizeBytes long.
    byte[] block = RandomNumberGenerator.GetBytes(cipher.BlockSizeBytes);
    byte[] encryptedBlock = new byte[cipher.BlockSizeBytes];
    cipher.EncryptBlock(block, encryptedBlock);

    // CBC with PKCS#7 padding. A new random IV for every message.
    byte[] iv = RandomNumberGenerator.GetBytes(cipher.BlockSizeBytes);
    byte[] ciphertext = cipher.EncryptCbc(message, iv);
    byte[] plaintext = cipher.DecryptCbc(ciphertext, iv);

    // CTR. A new random initial counter for every message. Unauthenticated.
    byte[] counter = RandomNumberGenerator.GetBytes(cipher.BlockSizeBytes);
    byte[] stream = cipher.TransformCtr(counter, message);
}

// Authenticated: CTR plus HMAC-SHA256. A nonce must never repeat under one key.
using var aead = new MkvCtrHmac(MkvBlockSize.Mkv256, key);
byte[] nonce = RandomNumberGenerator.GetBytes(aead.NonceSizeBytes);
byte[] encrypted = new byte[message.Length];
byte[] tag = new byte[MkvCtrHmac.TagSizeBytes];
aead.Encrypt(nonce, message, encrypted, tag);

byte[] decrypted = new byte[encrypted.Length];
aead.Decrypt(nonce, encrypted, tag, decrypted);

// Every mode below gets its own key: sharing one with raw block encryption leaks the GCM hash key or the CMAC subkeys.

// GCM: one message with a 12-byte nonce and a 16-byte tag. The tag is checked before any plaintext is written.
byte[] messageGcmKey = RandomNumberGenerator.GetBytes(32);
using var messageGcm = new MkvGcm(messageGcmKey, tagSizeInBytes: 16);
byte[] gcmNonce = RandomNumberGenerator.GetBytes(12);
byte[] associatedData = "header"u8.ToArray();
byte[] sealedMessage = new byte[message.Length];
byte[] messageTag = new byte[messageGcm.TagSizeInBytes];
messageGcm.Encrypt(gcmNonce, message, sealedMessage, messageTag, associatedData);

byte[] openedMessage = new byte[sealedMessage.Length];
messageGcm.Decrypt(gcmNonce, sealedMessage, messageTag, openedMessage, associatedData);

// CCM: a 7- to 13-byte nonce, and the tag length comes from the tag span.
byte[] ccmKey = RandomNumberGenerator.GetBytes(32);
using var ccm = new MkvCcm(ccmKey);
byte[] ccmNonce = RandomNumberGenerator.GetBytes(12);
byte[] ccmCiphertext = new byte[message.Length];
byte[] ccmTag = new byte[16];
ccm.Encrypt(ccmNonce, message, ccmCiphertext, ccmTag);

byte[] ccmPlaintext = new byte[ccmCiphertext.Length];
ccm.Decrypt(ccmNonce, ccmCiphertext, ccmTag, ccmPlaintext);

// Large data: segments over MkvGcm. Keep the segment size the same for decrypt.
// A random 7-byte prefix keeps one key to about 2^12 streams. Derive a key per stream for more.
byte[] gcmKey = RandomNumberGenerator.GetBytes(32);
using var gcm = new MkvGcm(gcmKey, tagSizeInBytes: 16);
byte[] noncePrefix = RandomNumberGenerator.GetBytes(MkvGcm.StreamNoncePrefixBytes);
using var plainStream = new MemoryStream(message);
using var sealedStream = new MemoryStream();
MkvGcmStreaming.Encrypt(gcm, noncePrefix, plainStream, sealedStream);

sealedStream.Position = 0;
using var openedStream = new MemoryStream();
MkvGcmStreaming.Decrypt(gcm, noncePrefix, sealedStream, openedStream);

// Sector-layer storage: XTS with a 32-byte key whose halves differ. A data unit number must not repeat under one key.
byte[] xtsKey = RandomNumberGenerator.GetBytes(32);
using var xts = new MkvXts(xtsKey);
byte[] sector = RandomNumberGenerator.GetBytes(512);
byte[] encryptedSector = new byte[sector.Length];
xts.Encrypt(dataUnitNumber: 0, sector, encryptedSector);
byte[] decryptedSector = new byte[sector.Length];
xts.Decrypt(dataUnitNumber: 0, encryptedSector, decryptedSector);

// Message authentication without encryption: CMAC (no nonce) or GMAC (a nonce that never repeats under one key).
byte[] cmacKey = RandomNumberGenerator.GetBytes(32);
using var cmac = new MkvCmac(MkvBlockSize.Mkv128, cmacKey, tagSizeInBytes: 16);
byte[] cmacTag = new byte[cmac.TagSizeInBytes];
cmac.ComputeTag(message, cmacTag);
bool cmacOk = cmac.VerifyTag(message, cmacTag);

byte[] gmacKey = RandomNumberGenerator.GetBytes(32);
using var gmac = new MkvGmac(gmacKey, tagSizeInBytes: 16);
byte[] gmacNonce = RandomNumberGenerator.GetBytes(12);
byte[] gmacTag = new byte[gmac.TagSizeInBytes];
gmac.ComputeTag(gmacNonce, message, gmacTag);
bool gmacOk = gmac.VerifyTag(gmacNonce, message, gmacTag);
```

Use `MkvCtrHmac`, `MkvGcm`, `MkvGcmStreaming` or `MkvCcm` for data from untrusted sources, and `MkvCmac` or `MkvGmac` when the data needs authentication only. Limits and key handling are in [docs/security.md](docs/security.md).

## API reference

Namespace `MkvBlockCipher`. Every type and member has XML documentation; this section lists the surface.

### Enums

| Type | Values |
| --- | --- |
| `MkvBlockSize` | `Mkv128` (16-byte block), `Mkv256` (32-byte block) |
| `MkvRevision` | `Rev2024`, `Rev2025` (default). See [Revisions](#revisions) |
| `MkvEngine` | `ConstantTime` (default), `VariableTime`. See [Engines](#engines) |

`MkvCipher` key lengths per block size. The other types state their own key length below.

| Block size | Key bytes | Key bits |
| --- | --- | --- |
| `Mkv128` | 16, 24, 32 | 128, 192, 256 |
| `Mkv256` | 32, 48, 64 | 256, 384, 512 |

### MkvCipher

Block cipher and modes under one key. Implements `IDisposable`.

| Member | Notes |
| --- | --- |
| `MkvCipher(MkvBlockSize, ReadOnlySpan<byte> key, MkvRevision = Rev2025, MkvEngine = ConstantTime)` | Runs the key schedule once. The key is not stored separately: `RK[0]` is the first half of the completed key, which is the whole key for a 4-word key |
| `int BlockSizeBytes` | 16 or 32 |
| `void EncryptBlock(source, destination)`, `void DecryptBlock(source, destination)` | One block, no mode |
| `int GetCiphertextLengthCbc(int plaintextLength, PaddingMode paddingMode = PKCS7)` | CBC output size. PKCS#7 always adds between 1 and `BlockSizeBytes` bytes. `PaddingMode.None` returns the input length and rejects a partial block |
| `byte[] EncryptCbc(plaintext, iv, paddingMode = PKCS7)`, `int EncryptCbc(plaintext, iv, destination, paddingMode = PKCS7)`, `bool TryEncryptCbc(plaintext, iv, destination, out bytesWritten, paddingMode = PKCS7)` | CBC with PKCS#7 padding, or with `PaddingMode.None` for whole blocks only. Other modes throw `ArgumentOutOfRangeException` |
| `byte[] DecryptCbc(ciphertext, iv, paddingMode = PKCS7)`, `int DecryptCbc(ciphertext, iv, destination, paddingMode = PKCS7)`, `bool TryDecryptCbc(ciphertext, iv, destination, out bytesWritten, paddingMode = PKCS7)` | CBC with padding removed. Bad padding throws `CryptographicException`. `PaddingMode.None` returns the ciphertext length and does not check padding |
| `byte[] EncryptCbcCts(plaintext, iv)`, `void EncryptCbcCts(plaintext, iv, destination)`, `byte[] DecryptCbcCts(ciphertext, iv)`, `void DecryptCbcCts(ciphertext, iv, destination)` | CBC ciphertext stealing (CS3): the output is the input length and no padding is added. Input is at least `BlockSizeBytes`; the destination must match the input length. One-block input is plain CBC. Unauthenticated |
| `void TransformCtr(initialCounter, source, destination)`, `byte[] TransformCtr(initialCounter, source)` | CTR keystream XOR. Encryption and decryption are the same call |
| `byte[] EncryptKeyWrap(plaintext)`, `void EncryptKeyWrap(plaintext, destination)` | MKV key wrap (the RFC 3394 construction, SP 800-38F). Input is a multiple of 8 bytes, at least 16. Output is 8 bytes longer. `Mkv128` only: `Mkv256` throws `InvalidOperationException` |
| `byte[] DecryptKeyWrap(ciphertext)`, `int DecryptKeyWrap(ciphertext, destination)` | Unwraps MKV key wrap. A failed integrity check zeroes the destination and throws `CryptographicException` |
| `byte[] EncryptKeyWrapPadded(plaintext)`, `void EncryptKeyWrapPadded(plaintext, destination)`, `int GetKeyWrapPaddedLength(plaintextLength)` (static) | MKV key wrap with padding (the RFC 5649 construction). Any non-empty input. The output is the input rounded up to 8 bytes, plus 8 bytes. `Mkv128` only |
| `byte[] DecryptKeyWrapPadded(ciphertext)`, `int DecryptKeyWrapPadded(ciphertext, destination)`, `bool TryDecryptKeyWrapPadded(ciphertext, destination, out bytesWritten)` | Unwraps MKV key wrap with padding. The key length comes from the wrapped value. A failed check throws `CryptographicException`. `TryDecrypt` returns `false` when the destination is shorter than `ciphertext.Length - 8` |
| `void Dispose()` | Zeroes the round keys. Later calls throw `ObjectDisposedException` |

### MkvCtrHmac

Authenticated mode: CTR, then HMAC-SHA256 over the associated data, the nonce and the ciphertext. Implements `IDisposable`.

| Member | Notes |
| --- | --- |
| `MkvCtrHmac(MkvBlockSize, ReadOnlySpan<byte> key, MkvRevision = Rev2025, MkvEngine = ConstantTime)` | The key must be exactly 32 bytes. Sub-keys are derived with HKDF |
| `int NonceSizeBytes` | `BlockSizeBytes - 4`: 12 or 28 |
| `const int TagSizeBytes` | 32 |
| `void Encrypt(nonce, plaintext, ciphertext, tag, associatedData = default)` | `ciphertext` has the length of `plaintext` |
| `void Decrypt(nonce, ciphertext, tag, plaintext, associatedData = default)` | Verifies the tag before decrypting. On failure zeroes `plaintext` and throws |
| `void Dispose()` | As for `MkvCipher` |

### MkvXts

IEEE 1619 XTS for sector-layer encryption: one data unit per call, length-preserving, no authentication. Implements `IDisposable`.

| Member | Notes |
| --- | --- |
| `MkvXts(ReadOnlySpan<byte> key, MkvRevision = Rev2025, MkvEngine = ConstantTime)` | The key is 32 or 64 bytes. The first half is the data key, the second the tweak key. The halves must differ. `Mkv128` only |
| `void Encrypt(ulong dataUnitNumber, plaintext, ciphertext)` | Data unit of 16 bytes to 2^20 blocks. The output has the input length. May be in place |
| `void Decrypt(ulong dataUnitNumber, ciphertext, plaintext)` | As `Encrypt`. Does not authenticate: a changed ciphertext decrypts without an error |
| `void Dispose()` | Zeroes both round-key sets. Later calls throw `ObjectDisposedException` |

### MkvGcm

GCM (SP 800-38D) with MKV-128 as the block cipher: authenticated encryption with a 12-byte nonce. Implements `IDisposable`.

| Member | Notes |
| --- | --- |
| `MkvGcm(ReadOnlySpan<byte> key, int tagSizeInBytes, MkvRevision = Rev2025, MkvEngine = ConstantTime)` | The key is 16, 24 or 32 bytes. The tag is 12 to 16 bytes. `Mkv128` only |
| `static KeySizes NonceByteSizes`, `static KeySizes TagByteSizes` | Nonce: exactly 12 bytes. Tag: 12 to 16 bytes |
| `int TagSizeInBytes` | Fixed at construction |
| `void Encrypt(nonce, plaintext, ciphertext, tag, associatedData = default)` | `ciphertext` has the length of `plaintext`. May be in place |
| `void Decrypt(nonce, ciphertext, tag, plaintext, associatedData = default)` | Verifies the tag before decrypting. On failure zeroes `plaintext` and throws |
| `const int StreamNoncePrefixBytes` | 7 |
| `void EncryptSegment(noncePrefix, segmentIndex, isLastSegment, plaintext, ciphertext, tag, associatedData = default)` | STREAM segment; nonce is prefix, big-endian index, last flag |
| `void DecryptSegment(noncePrefix, segmentIndex, isLastSegment, ciphertext, tag, plaintext, associatedData = default)` | As `Decrypt` |
| `void Dispose()` | As for `MkvCipher` |

### MkvGcmStreaming

Static segmented streams over `MkvGcm`, using the STREAM construction of ePrint 2015/189: each segment is sealed with GCM, and the nonce carries the segment index and a last-segment flag. Takes a source and a destination `Stream`; neither is disposed.

| Member | Notes |
| --- | --- |
| `const int DefaultSegmentSizeBytes`, `MinSegmentSizeBytes`, `MaxSegmentSizeBytes` | 65536, 16 and 16 MiB |
| `static void Encrypt(gcm, noncePrefix, source, destination, segmentSizeBytes = DefaultSegmentSizeBytes, associatedData = default)` | Reads `source` to its end, writes the segments, then flushes `destination`. The prefix is 7 bytes, the same for every segment |
| `static void Decrypt(gcm, noncePrefix, source, destination, segmentSizeBytes = DefaultSegmentSizeBytes, associatedData = default)` | Verifies each segment before it writes that segment's plaintext. Use the prefix, segment size and associated data of `Encrypt` |
| `static ValueTask EncryptAsync(gcm, noncePrefix, source, destination, segmentSizeBytes = DefaultSegmentSizeBytes, associatedData = default, cancellationToken = default)` | Async `Encrypt`. The arguments are checked before the call returns. Checks the token before each segment; segments already written stay written |
| `static ValueTask DecryptAsync(gcm, noncePrefix, source, destination, segmentSizeBytes = DefaultSegmentSizeBytes, associatedData = default, cancellationToken = default)` | Async `Decrypt`. Checks the token before each segment; segments already written stay written |

The wire format and the stream limits are in [docs/security.md](docs/security.md#mode-rules) and [docs/security.md](docs/security.md#limits). On any exception the output is incomplete: discard it. The `MkvGcm` must not be disposed until the call returns, or until the `ValueTask` completes.

### MkvCcm

CCM (SP 800-38C) with MKV-128 as the block cipher: authenticated encryption with a 7 to 13-byte nonce. The tag length comes from the `tag` span. Implements `IDisposable`.

| Member | Notes |
| --- | --- |
| `MkvCcm(ReadOnlySpan<byte> key, MkvRevision = Rev2025, MkvEngine = ConstantTime)` | The key is 16, 24 or 32 bytes. `Mkv128` only |
| `static KeySizes NonceByteSizes`, `static KeySizes TagByteSizes` | Nonce: 7 to 13 bytes. Tag: 4 to 16 bytes, an even length |
| `void Encrypt(nonce, plaintext, ciphertext, tag, associatedData = default)` | `ciphertext` has the length of `plaintext`. May be in place. The payload limit depends on the nonce length: see [docs/security.md](docs/security.md#limits) |
| `void Decrypt(nonce, ciphertext, tag, plaintext, associatedData = default)` | Decrypts, then verifies the tag. On failure zeroes `plaintext` and throws |
| `void Dispose()` | As for `MkvCipher` |

### MkvCmac

CMAC (SP 800-38B) with the MKV block cipher: a deterministic message authentication code with no nonce. Implements `IDisposable`.

| Member | Notes |
| --- | --- |
| `MkvCmac(MkvBlockSize, ReadOnlySpan<byte> key, int tagSizeInBytes, MkvRevision = Rev2025, MkvEngine = ConstantTime)` | The key lengths are those of `MkvCipher` for the block size. The tag is 8 bytes up to the block size. Over `Mkv256` the subkey constant 0x425 is this project's choice |
| `const int MinTagSizeInBytes` | 8 |
| `MkvBlockSize BlockSize`, `int TagSizeInBytes` | Fixed at construction |
| `void ComputeTag(data, tag)` | `tag` has `TagSizeInBytes` bytes and must not overlap `data` |
| `bool VerifyTag(data, tag)` | Fixed-time compare. Returns `false` on a mismatch |
| `void Dispose()` | Zeroes the subkeys and the round keys. Later calls throw `ObjectDisposedException` |

### MkvGmac

GMAC (SP 800-38D) with MKV-128: `MkvGcm` with an empty plaintext, so a tag equals the `MkvGcm.Encrypt` tag for the same key, nonce, tag size and data as associated data. Implements `IDisposable`.

| Member | Notes |
| --- | --- |
| `MkvGmac(ReadOnlySpan<byte> key, int tagSizeInBytes, MkvRevision = Rev2025, MkvEngine = ConstantTime)` | The key is 16, 24 or 32 bytes. The tag is 12 to 16 bytes. `Mkv128` only |
| `static KeySizes NonceByteSizes`, `static KeySizes TagByteSizes` | Nonce: exactly 12 bytes. Tag: 12 to 16 bytes |
| `int TagSizeInBytes` | Fixed at construction |
| `void ComputeTag(nonce, data, tag)` | `tag` has `TagSizeInBytes` bytes and must not overlap `data` or `nonce` |
| `bool VerifyTag(nonce, data, tag)` | Fixed-time compare. Returns `false` on a mismatch |
| `void Dispose()` | As for `MkvCipher` |

One `MkvCmac` or `MkvGmac` call covers at most `int.MaxValue` bytes, and the library has no incremental MAC for larger data. `MkvGcmStreaming` suits a caller who also wants encryption: it encrypts, and its associated data is a span with the same limit.

### Errors

| Exception | When |
| --- | --- |
| `ArgumentException` | A length is wrong, two buffers partially overlap, or a tag overlaps an input. `ParamName` names the argument |
| `CryptographicException` | Bad padding, a bad tag in `MkvCtrHmac`, `MkvGcm`, `MkvGcmStreaming` or `MkvCcm`, or a failed key-wrap integrity check. The message is always "The data could not be decrypted." `MkvCmac.VerifyTag` and `MkvGmac.VerifyTag` return `false` instead |
| `InvalidOperationException` | Key wrap methods on an `Mkv256` instance |
| `ObjectDisposedException` | A method is called after `Dispose` |

## Advanced usage

- **Allocation.** The span overloads allocate nothing per call, except that `MkvCtrHmac` allocates when concurrent calls grow its pool, and `MkvGcmStreaming` allocates at least two pinned buffers per call; its async overloads can allocate more. The `byte[]` overloads allocate the result. Create one cipher per key and reuse it.
- **Output sizes.** Use `BlockSizeBytes` for one block, `GetCiphertextLengthCbc` for CBC, `GetKeyWrapPaddedLength` for KWP, and the input length for CBC ciphertext stealing. The `Try` methods return `false` and write nothing when the destination is too short. The other overloads throw `ArgumentException`.
- **In-place.** The same start for source and destination is allowed in every encryption mode. Partial overlap throws. A tag must not overlap any input, in the AEAD and MAC types alike.
- **Counters.** `TransformCtr` takes an initial counter of one block. A call whose counter would wrap past all-ones throws before it writes anything.
- **Associated data.** `MkvCtrHmac`, `MkvGcm` and `MkvCcm` authenticate the associated data without encrypting it. Pass the same bytes to `Decrypt`.
- **Concurrency.** `MkvCipher` block, CBC, CTR and key-wrap calls may run concurrently on one instance, but `Dispose` must not overlap them. `MkvCtrHmac`, `MkvXts`, `MkvGcm`, `MkvCcm`, `MkvCmac` and `MkvGmac` calls may run concurrently, and `Dispose` must not overlap them. `MkvGcmStreaming` is static and may run concurrently when its `MkvGcm` may.
- **Limits.** Message length limits and nonce rules are in [docs/security.md](docs/security.md#limits).

## Revisions

Two revisions, `Rev2024` and `Rev2025` (default), share the S-box, the mix matrices and the round structure. `Rev2025` uses one more round, rotates each word in MixWords and adds round constants to the key schedule. The round count for each block size and key length is in [docs/algorithm.md](docs/algorithm.md#revisions).

## Engines

- `MkvEngine.ConstantTime` (default) is designed so that no branch or memory index depends on secret data. It uses an AVX-512 engine with 64 blocks per batch where the CPU and .NET allow 512-bit vectors, x64 SSSE3 kernels (with AVX2 and GFNI where the CPU has them), ARM64 AdvSimd kernels, or a scalar fallback.
- The AVX-512 engine has run on AVX-512 hardware in CI, first on an Intel Xeon Platinum 8370C, and runs there whenever the runner supports it, meaning AVX-512F, BW, CD, DQ, VL and GFNI. AVX-512 is not selectable on GitHub-hosted runners, so that coverage is opportunistic: the `default` Ubuntu leg probes the CPU, runs the AVX-512 guard tests when the engine is eligible, and records the CPU model and the verdict in its job summary. The engine has not been run under Intel SDE and is not measured. `DOTNET_PreferredVectorBitWidth=256` turns it off.
- `MkvEngine.VariableTime` is faster and variable time by design. Use it only for offline or batch work on a host with no untrusted co-resident code. Do not use it on multi-tenant servers, on cloud VMs, or anywhere an attacker can measure timing.
- On x64 Windows with a CPU that has GFNI, a default Native AOT publish ran `X64Engine` with AVX2 off and GFNI on (`scripts/aot-smoke.ps1`). A publish limited to `x86-64-v2` reported the same flags, so GFNI does not come from the baseline ISA. A CPU without GFNI has not been tested. `-p:IlcInstructionSet=native` turns AVX2 on.

## Security notes

- The library has not been independently audited.
- Use `MkvCtrHmac`, `MkvGcm`, `MkvGcmStreaming` or `MkvCcm` for untrusted data, and `MkvCmac` or `MkvGmac` when the data needs authentication only. CBC, CBC ciphertext stealing, CTR and XTS alone are unauthenticated.
- CBC IVs must be random, except that CBC ciphertext stealing for file names is deterministic by design. `MkvCtrHmac`, `MkvGcm` and `MkvCcm` nonces, and `MkvGcmStreaming` prefixes, must be unique per key.
- Never reuse a nonce, a CTR counter range or an XTS data unit number under one key. A repeated `MkvGmac` nonce leaks the GHASH key.
- Use a `MkvCmac` or `MkvGmac` key only for that MAC: a zero-block encryption under a `MkvCmac` key leaks its subkeys, and every `MkvGmac` tag is also a valid `MkvGcm` message under the same key.
- Key wrap protects key data under a key-encryption key. Use a key-encryption key only for key wrap, and see the key wrap rules in [docs/security.md](docs/security.md#mode-rules).
- `Dispose` zeroes the round keys. Details and limits are in [docs/security.md](docs/security.md).

## Benchmarks

Throughput in MB/s (10^6 bytes per second) on a 1 MiB payload, with `ConstantTime`, `Rev2025` and the BenchmarkDotNet Default job (no kernel toggles, so the CPU's preferred kernel path runs). Measured on one Intel Core i7-12700H machine running Windows 11.

| Operation | Mkv128 | Mkv256 |
| --- | ---: | ---: |
| CBC encrypt | 27.16 | 18.48 |
| CBC decrypt | 93.21 | 100.30 |
| CTR encrypt | 90.59 | 97.99 |
| CtrHmac encrypt | 83.03 | 80.13 |
| GCM encrypt | 185.09 | n/a |
| XTS encrypt | 273.21 | n/a |
| CMAC compute | 26.49 | 16.49 |
| GMAC compute | 926.65 | n/a |

The GCM, XTS, CMAC and GMAC rows are from `--quick` runs with a wide Error; see docs/benchmarks.md. They come from later quick runs on the current kernels, so they are not directly comparable with the other rows, which predate them. CMAC and GMAC authenticate the whole 1 MiB payload as one call.

The full tables, the kernel-path rows and the VariableTime gate are in [docs/benchmarks.md](docs/benchmarks.md).

## Development

Requirements: the .NET SDK pinned in `global.json`, 10.0.400 or a later 10.0 feature band. Everything else comes from NuGet.

| Script | Does |
| --- | --- |
| `scripts/build.sh [Debug\|Release]` | Builds the solution. Default `Debug` |
| `scripts/test.sh [Debug\|Release] [args]` | Runs the tests. Default `Debug`. Extra arguments go to `dotnet test`; CI adds a GitHub summary without passed tests and a TRX report |
| `scripts/coverage.sh [Debug\|Release]` | Runs the tests with coverage and writes an HTML report to `artifacts/coverage/report/`. Default `Release` |
| `scripts/lint.sh` | `dotnet format --verify-no-changes` |
| `scripts/bench.sh [args]` | Runs the BenchmarkDotNet suite. See [docs/benchmarks.md](docs/benchmarks.md) |

Each script has a `.ps1` twin.

```text
src/MkvBlockCipher/           the library: public API, Modes/, Primitives/, Kernels/ (engines)
tests/MkvBlockCipher.Tests/   xUnit v3 on Microsoft.Testing.Platform; published test vectors in TestData/
benchmarks/                   BenchmarkDotNet project
docs/                         algorithm, security and benchmark notes
```

CI runs in `.github/workflows`. Build runs on Ubuntu, Windows and macOS. Test runs on Ubuntu with the default kernels and with the scalar, GFNI-off, AVX2-off and AVX2-and-GFNI-off paths, plus an ARM64 macOS leg that fails if its ARM64 tests do not run. Each test leg's job summary lists failed and skipped tests only; the full results are uploaded as a TRX artifact per leg. The `default` Ubuntu leg also probes its runner for the AVX-512 flags the engine needs and records the result in the job summary; the AVX-512 guard tests run only when the engine is eligible. Coverage, lint and the native AOT smoke publish run as their own jobs. All of these run on pushes and pull requests to `main`. Pushing a tag `vX.Y.Z`, optionally with a `-suffix`, packs the library and creates a GitHub Release without the `.nupkg` attached. No package is published anywhere.

## About this implementation

This repository is an independent, unofficial interpretation of the MKV block cipher, based only on publicly available reference material. It is not affiliated with or endorsed by any standards body or the algorithm's designers; see [DISCLAIMER.md](DISCLAIMER.md).

## License

The repository is published for viewing only. Use requires prior written permission from the author. See [LICENSE](LICENSE).
