using System.Security.Cryptography;

namespace MkvBlockCipher;

/// <summary>
/// Message authentication: GMAC (SP 800-38D) over the MKV 128-bit block cipher, with a 12-byte nonce and a tag of 12 to
/// 16 bytes. The key is read only during construction.
/// </summary>
/// <remarks>
/// GMAC is GCM with an empty plaintext. Use each nonce once per key: a repeated nonce reveals the GHASH key and allows
/// forgeries. Use the key for GMAC only, because every tag is also a valid <see cref="MkvGcm"/> message under the same
/// key. A truncated tag gives weaker forgery resistance. Concurrent ComputeTag and VerifyTag calls are safe after
/// construction; Dispose must not overlap them.
/// </remarks>
public sealed class MkvGmac : IDisposable
{
    private readonly MkvGcm _gcm;
    private bool _disposed;

    /// <summary>Nonce lengths in bytes: exactly 12.</summary>
    public static KeySizes NonceByteSizes => MkvGcm.NonceByteSizes;

    /// <summary>Tag lengths in bytes: 12 to 16.</summary>
    public static KeySizes TagByteSizes => MkvGcm.TagByteSizes;

    /// <summary>Derives the GHASH key from <paramref name="key"/>. The key is read only during construction.</summary>
    /// <param name="key">16, 24 or 32 bytes (MKV-128).</param>
    /// <param name="tagSizeInBytes">Tag length in bytes: 12 to 16.</param>
    /// <param name="revision">Algorithm revision. Defaults to <see cref="MkvRevision.Rev2025"/>.</param>
    /// <param name="engine">Engine implementation. Defaults to <see cref="MkvEngine.ConstantTime"/>.</param>
    /// <exception cref="ArgumentException"><paramref name="key"/> is not a valid MKV-128 key length.</exception>
    /// <exception cref="ArgumentOutOfRangeException">
    /// <paramref name="tagSizeInBytes"/> is outside 12 to 16, or an enum argument is not a defined value.
    /// </exception>
    public MkvGmac(
        ReadOnlySpan<byte> key,
        int tagSizeInBytes,
        MkvRevision revision = MkvRevision.Rev2025,
        MkvEngine engine = MkvEngine.ConstantTime)
    {
        _gcm = new MkvGcm(key, tagSizeInBytes, revision, engine);
    }

    /// <summary>Tag length in bytes, fixed at construction.</summary>
    public int TagSizeInBytes => _gcm.TagSizeInBytes;

    /// <summary>Computes the tag of <paramref name="data"/> under <paramref name="nonce"/> and writes it to <paramref name="tag"/>.</summary>
    /// <param name="nonce">Exactly 12 bytes, unique per key.</param>
    /// <param name="data">Data to authenticate. Any length, including zero.</param>
    /// <param name="tag"><see cref="TagSizeInBytes"/> bytes. Receives the tag.</param>
    /// <exception cref="ObjectDisposedException">The instance has been disposed.</exception>
    /// <exception cref="ArgumentException">
    /// A length is wrong, or <paramref name="tag"/> overlaps <paramref name="data"/> or <paramref name="nonce"/>.
    /// Nothing is written in these cases.
    /// </exception>
    public void ComputeTag(ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> data, Span<byte> tag)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        _gcm.Encrypt(nonce, ReadOnlySpan<byte>.Empty, Span<byte>.Empty, tag, data);
    }

    /// <summary>Checks <paramref name="tag"/> against the tag of <paramref name="data"/> in fixed time.</summary>
    /// <param name="nonce">Exactly 12 bytes, the nonce used to compute the tag.</param>
    /// <param name="data">The authenticated data.</param>
    /// <param name="tag"><see cref="TagSizeInBytes"/> bytes, the tag to check.</param>
    /// <returns>True if the tag matches.</returns>
    /// <exception cref="ObjectDisposedException">The instance has been disposed.</exception>
    /// <exception cref="ArgumentException"><paramref name="nonce"/> or <paramref name="tag"/> has the wrong length.</exception>
    public bool VerifyTag(ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> data, ReadOnlySpan<byte> tag)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (tag.Length != TagSizeInBytes)
        {
            throw new ArgumentException($"Expected {TagSizeInBytes} bytes.", nameof(tag));
        }

        Span<byte> expected = stackalloc byte[TagByteSizes.MaxSize].Slice(0, TagSizeInBytes);
        try
        {
            _gcm.Encrypt(nonce, ReadOnlySpan<byte>.Empty, Span<byte>.Empty, expected, data);
            return CryptographicOperations.FixedTimeEquals(expected, tag);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(expected);
        }
    }

    /// <summary>
    /// Zeroes the key material. ComputeTag and VerifyTag throw <see cref="ObjectDisposedException"/> afterwards.
    /// A second call does nothing.
    /// </summary>
    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        _gcm.Dispose();
    }
}
