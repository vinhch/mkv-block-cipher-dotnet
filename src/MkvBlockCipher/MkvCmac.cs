using System.Security.Cryptography;
using MkvBlockCipher.Modes;

namespace MkvBlockCipher;

/// <summary>
/// Message authentication: CMAC (SP 800-38B) over the MKV block cipher, with a tag of 8 bytes up to the block size.
/// The key is read only during construction.
/// </summary>
/// <remarks>
/// Use the key for this MAC only, never also for encryption or another MAC. Over <see cref="MkvBlockSize.Mkv256"/> the
/// subkey constant is 0x425, this project's choice: NIST approves CMAC only for 64- and 128-bit blocks, so no
/// conformance is claimed for it. A truncated tag gives weaker forgery resistance. Concurrent ComputeTag and VerifyTag
/// calls are safe after construction; Dispose must not overlap them.
/// </remarks>
public sealed class MkvCmac : IDisposable
{
    /// <summary>Shortest tag in bytes. The longest is the block size: 16 or 32.</summary>
    public const int MinTagSizeInBytes = 8;

    private readonly MkvCipher _cipher;

    // K1 then K2, each one block. Pinned so the GC cannot leave an unzeroed copy behind.
    private readonly byte[] _subkeys;
    private bool _disposed;

    /// <summary>Derives the CMAC subkeys from <paramref name="key"/>. The key is read only during construction.</summary>
    /// <param name="blockSize">Block size of the cipher.</param>
    /// <param name="key">16, 24 or 32 bytes for Mkv128; 32, 48 or 64 bytes for Mkv256.</param>
    /// <param name="tagSizeInBytes">Tag length in bytes: <see cref="MinTagSizeInBytes"/> up to the block size.</param>
    /// <param name="revision">Algorithm revision. Defaults to <see cref="MkvRevision.Rev2025"/>.</param>
    /// <param name="engine">Engine implementation. Defaults to <see cref="MkvEngine.ConstantTime"/>.</param>
    /// <exception cref="ArgumentException"><paramref name="key"/> is not a valid key length for the block size.</exception>
    /// <exception cref="ArgumentOutOfRangeException">
    /// <paramref name="tagSizeInBytes"/> is out of range, or an enum argument is not a defined value.
    /// </exception>
    public MkvCmac(
        MkvBlockSize blockSize,
        ReadOnlySpan<byte> key,
        int tagSizeInBytes,
        MkvRevision revision = MkvRevision.Rev2025,
        MkvEngine engine = MkvEngine.ConstantTime)
    {
        if (!Enum.IsDefined(blockSize))
        {
            throw new ArgumentOutOfRangeException(nameof(blockSize));
        }

        int blockBytes = blockSize == MkvBlockSize.Mkv128 ? 16 : 32;
        if (tagSizeInBytes < MinTagSizeInBytes || tagSizeInBytes > blockBytes)
        {
            throw new ArgumentOutOfRangeException(
                nameof(tagSizeInBytes), $"Expected a tag of {MinTagSizeInBytes} to {blockBytes} bytes.");
        }

        BlockSize = blockSize;
        TagSizeInBytes = tagSizeInBytes;
        _cipher = new MkvCipher(blockSize, key, revision, engine);
        try
        {
            _subkeys = GC.AllocateArray<byte>(2 * blockBytes, pinned: true);
            Cmac.DeriveSubkeys(
                _cipher.Engine, _cipher.RoundKeys, _subkeys.AsSpan(0, blockBytes), _subkeys.AsSpan(blockBytes));
        }
        catch
        {
            _cipher.Dispose();
            throw;
        }
    }

    /// <summary>Block size of the cipher, fixed at construction.</summary>
    public MkvBlockSize BlockSize { get; }

    /// <summary>Tag length in bytes, fixed at construction.</summary>
    public int TagSizeInBytes { get; }

    /// <summary>Computes the tag of <paramref name="data"/> and writes it to <paramref name="tag"/>.</summary>
    /// <param name="data">Data to authenticate. Any length, including zero.</param>
    /// <param name="tag"><see cref="TagSizeInBytes"/> bytes. Receives the tag.</param>
    /// <exception cref="ObjectDisposedException">The instance has been disposed.</exception>
    /// <exception cref="ArgumentException">
    /// <paramref name="tag"/> has the wrong length or overlaps <paramref name="data"/>. Nothing is written.
    /// </exception>
    public void ComputeTag(ReadOnlySpan<byte> data, Span<byte> tag)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        RequireLength(tag, TagSizeInBytes, nameof(tag));
        RequireDisjoint(tag, data, nameof(tag));
        Compute(data, tag);
    }

    /// <summary>Checks <paramref name="tag"/> against the tag of <paramref name="data"/> in fixed time.</summary>
    /// <param name="data">The authenticated data.</param>
    /// <param name="tag"><see cref="TagSizeInBytes"/> bytes, the tag to check.</param>
    /// <returns>True if the tag matches.</returns>
    /// <exception cref="ObjectDisposedException">The instance has been disposed.</exception>
    /// <exception cref="ArgumentException"><paramref name="tag"/> has the wrong length.</exception>
    public bool VerifyTag(ReadOnlySpan<byte> data, ReadOnlySpan<byte> tag)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        RequireLength(tag, TagSizeInBytes, nameof(tag));
        Span<byte> expected = stackalloc byte[_cipher.BlockSizeBytes].Slice(0, TagSizeInBytes);
        try
        {
            Compute(data, expected);
            return CryptographicOperations.FixedTimeEquals(expected, tag);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(expected);
        }
    }

    /// <summary>
    /// Zeroes the subkeys and the cipher's round keys. ComputeTag and VerifyTag throw
    /// <see cref="ObjectDisposedException"/> afterwards. A second call does nothing.
    /// </summary>
    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        CryptographicOperations.ZeroMemory(_subkeys);
        _cipher.Dispose();
    }

    private void Compute(ReadOnlySpan<byte> data, Span<byte> tag)
    {
        int blockBytes = _cipher.BlockSizeBytes;
        Cmac.ComputeTag(
            _cipher.Engine,
            _cipher.RoundKeys,
            _subkeys.AsSpan(0, blockBytes),
            _subkeys.AsSpan(blockBytes),
            data,
            tag);
    }

    private static void RequireDisjoint(ReadOnlySpan<byte> output, ReadOnlySpan<byte> input, string paramName)
    {
        if (MemoryExtensions.Overlaps(output, input))
        {
            throw new ArgumentException("Output overlaps an input.", paramName);
        }
    }

    private static void RequireLength(ReadOnlySpan<byte> value, int expected, string paramName)
    {
        if (value.Length != expected)
        {
            throw new ArgumentException($"Expected {expected} bytes.", paramName);
        }
    }
}
