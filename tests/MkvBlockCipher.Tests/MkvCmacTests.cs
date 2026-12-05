using Xunit;
using static MkvBlockCipher.Tests.Modes.ModeTestSupport;

namespace MkvBlockCipher.Tests;

public sealed class MkvCmacTests
{
    private const int KeyBytes = 32;

    // Frozen output: any change here breaks stored tags. Project-computed, not a standard vector. Key 00..1F, message
    // bytes i % 256, full block-size tags.
    public static TheoryData<MkvBlockSize, int, string> FrozenCases() => new()
    {
        { MkvBlockSize.Mkv128, 0, "9790029145237B37A15BBAB01A231593" },
        { MkvBlockSize.Mkv128, 16, "5457090B49418FE47EF29E42CE085771" },
        { MkvBlockSize.Mkv128, 24, "C229DD22B0969081A57EF910AB8D61AD" },
        { MkvBlockSize.Mkv128, 64, "B0FF641DA84A1EDE694ED87B107BCDAE" },
        { MkvBlockSize.Mkv256, 0, "5212667C6613624454A83CC0CDC9D4936D0AABB2310AF33B0B689618397D91CA" },
        { MkvBlockSize.Mkv256, 32, "76FD5E082192C866D04C63105EEEEA2955318DEE23A8D79662488286DE89FFFF" },
        { MkvBlockSize.Mkv256, 40, "A1025B162C09461EA2258078D3D670CDA84A3785EE3F710FFFCA61797FF90901" },
        { MkvBlockSize.Mkv256, 128, "AB884D9F347F0259AF2FC9C17385F11518517CDD0A54FF7DC85A82AD11D4A907" },
    };

    public static TheoryData<MkvBlockSize> BlockSizes() => new() { MkvBlockSize.Mkv128, MkvBlockSize.Mkv256 };

    public static TheoryData<MkvBlockSize, int> RoundTripCases()
    {
        TheoryData<MkvBlockSize, int> cases = new();
        foreach (MkvBlockSize blockSize in new[] { MkvBlockSize.Mkv128, MkvBlockSize.Mkv256 })
        {
            int b = BlockBytes(blockSize);
            foreach (int length in new[] { 0, 1, b - 1, b, b + 1, 1000 })
            {
                cases.Add(blockSize, length);
            }
        }

        return cases;
    }

    public static TheoryData<MkvBlockSize, int> BadTagSizes() => new()
    {
        { MkvBlockSize.Mkv128, 7 },
        { MkvBlockSize.Mkv128, 17 },
        { MkvBlockSize.Mkv256, 7 },
        { MkvBlockSize.Mkv256, 33 },
    };

    private static byte[] Key() => Sequence(KeyBytes, i => (byte)i);

    private static byte[] Sequence(int length, Func<int, byte> value)
    {
        byte[] bytes = new byte[length];
        for (int i = 0; i < length; i++)
        {
            bytes[i] = value(i);
        }

        return bytes;
    }

    private static byte[] Message(int length) => Sequence(length, i => (byte)(i % 256));

    private static byte[] Tag(MkvCmac cmac, byte[] data)
    {
        byte[] tag = new byte[cmac.TagSizeInBytes];
        cmac.ComputeTag(data, tag);
        return tag;
    }

    [Theory]
    [MemberData(nameof(FrozenCases))]
    public void Frozen_mkv_vectors(MkvBlockSize blockSize, int length, string tagHex)
    {
        using MkvCmac cmac = new(blockSize, Key(), BlockBytes(blockSize));
        byte[] data = Message(length);
        byte[] tag = Tag(cmac, data);
        Assert.Equal(tagHex, Convert.ToHexString(tag));
        Assert.True(cmac.VerifyTag(data, tag));
    }

    [Theory]
    [MemberData(nameof(RoundTripCases))]
    public void Round_trip(MkvBlockSize blockSize, int length)
    {
        using MkvCmac cmac = new(blockSize, Key(), BlockBytes(blockSize));
        byte[] data = SeededBytes(length, 1);
        Assert.True(cmac.VerifyTag(data, Tag(cmac, data)));
    }

    [Theory]
    [MemberData(nameof(BlockSizes))]
    public void Boundary_lengths_differ_and_round_trip(MkvBlockSize blockSize)
    {
        int b = BlockBytes(blockSize);
        using MkvCmac cmac = new(blockSize, Key(), b);
        byte[] shortTag = Tag(cmac, Message(b - 1));
        byte[] exactTag = Tag(cmac, Message(b));
        byte[] longTag = Tag(cmac, Message(b + 1));

        Assert.NotEqual(shortTag, exactTag);
        Assert.NotEqual(exactTag, longTag);
        Assert.NotEqual(shortTag, longTag);
        Assert.True(cmac.VerifyTag(Message(b - 1), shortTag));
        Assert.True(cmac.VerifyTag(Message(b), exactTag));
        Assert.True(cmac.VerifyTag(Message(b + 1), longTag));
    }

    [Theory]
    [MemberData(nameof(BlockSizes))]
    public void Flipped_tag_or_data_bit_fails(MkvBlockSize blockSize)
    {
        int b = BlockBytes(blockSize);
        using MkvCmac cmac = new(blockSize, Key(), b);
        byte[] data = Message(40);
        byte[] tag = Tag(cmac, data);

        byte[] badTag = (byte[])tag.Clone();
        badTag[b - 1] ^= 0x01;
        Assert.False(cmac.VerifyTag(data, badTag));

        byte[] badData = (byte[])data.Clone();
        badData[0] ^= 0x80;
        Assert.False(cmac.VerifyTag(badData, tag));
    }

    [Theory]
    [MemberData(nameof(BlockSizes))]
    public void Truncated_tags_are_prefixes(MkvBlockSize blockSize)
    {
        int b = BlockBytes(blockSize);
        byte[] data = Message(50);
        using MkvCmac full = new(blockSize, Key(), b);
        byte[] fullTag = Tag(full, data);

        for (int size = MkvCmac.MinTagSizeInBytes; size <= b; size++)
        {
            using MkvCmac cmac = new(blockSize, Key(), size);
            byte[] tag = Tag(cmac, data);
            Assert.Equal(fullTag.AsSpan(0, size).ToArray(), tag);
            Assert.True(cmac.VerifyTag(data, tag));
        }
    }

    [Theory]
    [MemberData(nameof(BadTagSizes))]
    public void Tag_size_out_of_range_throws(MkvBlockSize blockSize, int tagSize)
    {
        ArgumentOutOfRangeException exception =
            Assert.Throws<ArgumentOutOfRangeException>(() => new MkvCmac(blockSize, Key(), tagSize));
        Assert.Equal("tagSizeInBytes", exception.ParamName);
    }

    [Fact]
    public void Undefined_block_size_throws()
    {
        ArgumentOutOfRangeException exception =
            Assert.Throws<ArgumentOutOfRangeException>(() => new MkvCmac((MkvBlockSize)99, Key(), 16));
        Assert.Equal("blockSize", exception.ParamName);
    }

    [Theory]
    [InlineData(17)]
    [InlineData(24)]
    [InlineData(32)]
    public void Mkv256_accepts_tag_sizes_17_to_32(int tagSize)
    {
        using MkvCmac cmac = new(MkvBlockSize.Mkv256, Key(), tagSize);
        byte[] data = Message(100);
        byte[] tag = Tag(cmac, data);
        Assert.Equal(tagSize, tag.Length);
        Assert.True(cmac.VerifyTag(data, tag));
    }

    [Fact]
    public void Wrong_tag_length_throws_in_compute_and_verify()
    {
        using MkvCmac cmac = new(MkvBlockSize.Mkv128, Key(), 12);
        byte[] data = Message(10);
        foreach (int length in new[] { 11, 13 })
        {
            byte[] tag = new byte[length];
            AssertRejectsParameter("tag", () => cmac.ComputeTag(data, tag));
            AssertRejectsParameter("tag", () => cmac.VerifyTag(data, tag));
        }
    }

    [Fact]
    public void Tag_overlapping_data_throws()
    {
        using MkvCmac cmac = new(MkvBlockSize.Mkv128, Key(), 16);
        byte[] buffer = Message(32);
        byte[] before = (byte[])buffer.Clone();
        AssertRejectsParameter("tag", () => cmac.ComputeTag(buffer, buffer.AsSpan(8, 16)));
        Assert.Equal(before, buffer);
    }

    [Fact]
    public void Wrong_key_length_throws()
    {
        Assert.Throws<ArgumentException>(() => new MkvCmac(MkvBlockSize.Mkv128, SeededBytes(64, 2), 16));
    }

    [Theory]
    [InlineData(MkvEngine.VariableTime)]
    public void Engine_choice_does_not_change_output(MkvEngine engine)
    {
        byte[] data = Message(87);
        using MkvCmac reference = new(MkvBlockSize.Mkv128, Key(), 16);
        using MkvCmac other = new(MkvBlockSize.Mkv128, Key(), 16, engine: engine);
        Assert.Equal(Tag(reference, data), Tag(other, data));
    }

    [Fact]
    public void Concurrent_calls_agree()
    {
        using MkvCmac cmac = new(MkvBlockSize.Mkv256, Key(), 32);
        byte[] data = SeededBytes(1000, 4);
        byte[] expected = Tag(cmac, data);

        byte[][] results = new byte[64][];
        Parallel.For(0, results.Length, i => results[i] = Tag(cmac, data));

        Assert.All(results, result => Assert.Equal(expected, result));
    }

    [Fact]
    public void Disposed_throws()
    {
        MkvCmac cmac = new(MkvBlockSize.Mkv256, Key(), 16);
        cmac.Dispose();
        cmac.Dispose();

        byte[] tag = new byte[16];
        Assert.Throws<ObjectDisposedException>(() => cmac.ComputeTag(new byte[4], tag));
        Assert.Throws<ObjectDisposedException>(() => cmac.VerifyTag(new byte[4], tag));
        Assert.Equal(16, cmac.TagSizeInBytes);
        Assert.Equal(MkvBlockSize.Mkv256, cmac.BlockSize);
    }
}
