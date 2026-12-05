using System.Security.Cryptography;
using MkvBlockCipher.Kernels;

namespace MkvBlockCipher.Modes;

// CMAC over one block cipher, as SP 800-38B defines it for 16-byte blocks and extends here to 32-byte blocks. Doubling
// is big-endian; Rb is 0x87 for 16-byte blocks and 0x425 for 32-byte blocks, which is this project's choice. Callers
// check lengths first.
internal static class Cmac
{
    private const int MaxBlockBytes = 32;

    // result = value * x in GF(2^b), where b is 8 * value.Length (128 or 256). result may be the same span as value.
    internal static void Double(ReadOnlySpan<byte> value, Span<byte> result)
    {
        // All ones when the top bit is set, read before the shift so the reduction needs no branch on data.
        byte mask = (byte)-(value[0] >> 7);
        for (int i = 0; i < value.Length - 1; i++)
        {
            result[i] = (byte)((value[i] << 1) | (value[i + 1] >> 7));
        }

        result[value.Length - 1] = (byte)(value[^1] << 1);
        if (value.Length == 16)
        {
            result[15] ^= (byte)(0x87 & mask);
        }
        else
        {
            result[30] ^= (byte)(0x04 & mask);
            result[31] ^= (byte)(0x25 & mask);
        }
    }

    // K1 = dbl(L) and K2 = dbl(K1) with L = E_K(0^b). k1 and k2 are one block long.
    internal static void DeriveSubkeys(BlockEngine engine, ReadOnlySpan<byte> roundKeys, Span<byte> k1, Span<byte> k2)
    {
        Span<byte> l = stackalloc byte[k1.Length];
        l.Clear();
        engine.EncryptBlocks(roundKeys, l, l);
        Double(l, k1);
        Double(k1, k2);
        CryptographicOperations.ZeroMemory(l);
    }

    // Writes the first tag.Length bytes (1 to one block) of the CMAC of data.
    internal static void ComputeTag(
        BlockEngine engine,
        ReadOnlySpan<byte> roundKeys,
        ReadOnlySpan<byte> k1,
        ReadOnlySpan<byte> k2,
        ReadOnlySpan<byte> data,
        Span<byte> tag)
    {
        int blockBytes = k1.Length;
        Span<byte> state = stackalloc byte[MaxBlockBytes];
        Span<byte> last = stackalloc byte[MaxBlockBytes];
        state = state[..blockBytes];
        last = last[..blockBytes];
        state.Clear();

        bool isCompleteFinalBlock = data.Length > 0 && data.Length % blockBytes == 0;
        // Every block but the last; an empty message is one padded block.
        int leadingBlocks = Math.Max(data.Length - 1, 0) / blockBytes;
        for (int block = 0; block < leadingBlocks; block++)
        {
            Xor(state, data.Slice(block * blockBytes, blockBytes));
            engine.EncryptBlocks(roundKeys, state, state);
        }

        ReadOnlySpan<byte> tail = data[(leadingBlocks * blockBytes)..];
        tail.CopyTo(last);
        if (isCompleteFinalBlock)
        {
            Xor(last, k1);
        }
        else
        {
            last[tail.Length] = 0x80;
            last[(tail.Length + 1)..].Clear();
            Xor(last, k2);
        }

        Xor(state, last);
        engine.EncryptBlocks(roundKeys, state, state);
        state[..tag.Length].CopyTo(tag);
        CryptographicOperations.ZeroMemory(state);
        CryptographicOperations.ZeroMemory(last);
    }

    private static void Xor(Span<byte> target, ReadOnlySpan<byte> source)
    {
        for (int i = 0; i < target.Length; i++)
        {
            target[i] ^= source[i];
        }
    }
}
