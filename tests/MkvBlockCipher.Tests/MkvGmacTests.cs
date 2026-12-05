using Xunit;
using static MkvBlockCipher.Tests.Modes.ModeTestSupport;

namespace MkvBlockCipher.Tests;

public sealed class MkvGmacTests
{
    private const int NonceBytes = 12;
    private const int KeyBytes = 32;

    // Frozen output: any change here breaks stored tags. Project-computed, not a standard vector.
    private const string FrozenTagHex = "4C9E75AFADA7095407EDF6CA66EC9BEC";

    public static TheoryData<int, int> MatchCases()
    {
        TheoryData<int, int> cases = new();
        foreach (int dataLength in new[] { 0, 1, 15, 16, 17, 1000 })
        {
            foreach (int tagSize in new[] { 12, 13, 14, 15, 16 })
            {
                cases.Add(dataLength, tagSize);
            }
        }

        return cases;
    }

    private static byte[] Sequence(int length, int start = 0)
    {
        byte[] bytes = new byte[length];
        for (int i = 0; i < length; i++)
        {
            bytes[i] = (byte)(start + i);
        }

        return bytes;
    }

    private static byte[] Key() => Sequence(KeyBytes);

    private static byte[] Tag(MkvGmac gmac, byte[] nonce, byte[] data)
    {
        byte[] tag = new byte[gmac.TagSizeInBytes];
        gmac.ComputeTag(nonce, data, tag);
        return tag;
    }

    [Fact]
    public void Sizes_match_gcm()
    {
        Assert.Equal(MkvGcm.NonceByteSizes.MinSize, MkvGmac.NonceByteSizes.MinSize);
        Assert.Equal(MkvGcm.NonceByteSizes.MaxSize, MkvGmac.NonceByteSizes.MaxSize);
        Assert.Equal(MkvGcm.TagByteSizes.MinSize, MkvGmac.TagByteSizes.MinSize);
        Assert.Equal(MkvGcm.TagByteSizes.MaxSize, MkvGmac.TagByteSizes.MaxSize);
    }

    [Theory]
    [MemberData(nameof(MatchCases))]
    public void Matches_gcm_with_empty_plaintext(int dataLength, int tagSize)
    {
        byte[] nonce = SeededBytes(NonceBytes, 1);
        byte[] data = SeededBytes(dataLength, 2);
        using MkvGmac gmac = new(Key(), tagSize);
        using MkvGcm gcm = new(Key(), tagSize);

        byte[] expected = new byte[tagSize];
        gcm.Encrypt(nonce, [], [], expected, data);

        Assert.Equal(expected, Tag(gmac, nonce, data));
    }

    [Fact]
    public void Frozen_mkv_vector()
    {
        using MkvGmac gmac = new(Key(), 16);
        byte[] nonce = Sequence(NonceBytes, 0xA0);
        byte[] data = Sequence(40);
        byte[] tag = Tag(gmac, nonce, data);

        Assert.Equal(FrozenTagHex, Convert.ToHexString(tag));
        Assert.True(gmac.VerifyTag(nonce, data, tag));
    }

    [Theory]
    [InlineData("tag")]
    [InlineData("data")]
    [InlineData("nonce")]
    public void Flipped_tag_data_or_nonce_bit_fails(string target)
    {
        using MkvGmac gmac = new(Key(), 16);
        byte[] nonce = SeededBytes(NonceBytes, 3);
        byte[] data = SeededBytes(40, 4);
        byte[] tag = Tag(gmac, nonce, data);
        Assert.True(gmac.VerifyTag(nonce, data, tag));

        switch (target)
        {
            case "tag":
                tag[15] ^= 0x01;
                break;
            case "data":
                data[0] ^= 0x80;
                break;
            default:
                nonce[0] ^= 0x01;
                break;
        }

        Assert.False(gmac.VerifyTag(nonce, data, tag));
    }

    [Theory]
    [InlineData(12)]
    [InlineData(13)]
    [InlineData(14)]
    [InlineData(15)]
    [InlineData(16)]
    public void Truncated_tag_sizes_12_to_16(int tagSize)
    {
        using MkvGmac gmac = new(Key(), tagSize);
        byte[] nonce = SeededBytes(NonceBytes, 5);
        byte[] data = SeededBytes(33, 6);
        byte[] tag = Tag(gmac, nonce, data);

        Assert.Equal(tagSize, tag.Length);
        Assert.True(gmac.VerifyTag(nonce, data, tag));
    }

    [Theory]
    [InlineData(11)]
    [InlineData(17)]
    public void Tag_size_out_of_range_throws(int tagSize)
    {
        ArgumentOutOfRangeException exception =
            Assert.Throws<ArgumentOutOfRangeException>(() => new MkvGmac(Key(), tagSize));
        Assert.Equal("tagSizeInBytes", exception.ParamName);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(11)]
    [InlineData(13)]
    public void Nonce_not_12_throws(int nonceLength)
    {
        using MkvGmac gmac = new(Key(), 16);
        byte[] nonce = new byte[nonceLength];
        byte[] data = new byte[10];
        byte[] tag = new byte[16];

        AssertRejectsParameter("nonce", () => gmac.ComputeTag(nonce, data, tag));
        AssertRejectsParameter("nonce", () => gmac.VerifyTag(nonce, data, tag));
    }

    [Fact]
    public void Wrong_tag_length_throws_in_compute_and_verify()
    {
        using MkvGmac gmac = new(Key(), 12);
        byte[] nonce = new byte[NonceBytes];
        byte[] data = new byte[10];
        foreach (int length in new[] { 11, 13 })
        {
            byte[] tag = new byte[length];
            AssertRejectsParameter("tag", () => gmac.ComputeTag(nonce, data, tag));
            AssertRejectsParameter("tag", () => gmac.VerifyTag(nonce, data, tag));
        }
    }

    [Fact]
    public void Tag_overlapping_data_or_nonce_throws()
    {
        using MkvGmac gmac = new(Key(), 16);
        byte[] buffer = new byte[64];
        AssertRejectsParameter("tag", () => gmac.ComputeTag(new byte[NonceBytes], buffer, buffer.AsSpan(8, 16)));
        AssertRejectsParameter("tag", () => gmac.ComputeTag(buffer.AsSpan(0, NonceBytes), new byte[4], buffer.AsSpan(4, 16)));
    }

    [Fact]
    public void Disposed_throws()
    {
        MkvGmac gmac = new(Key(), 16);
        gmac.Dispose();
        gmac.Dispose();

        byte[] nonce = new byte[NonceBytes];
        byte[] tag = new byte[16];
        Assert.Throws<ObjectDisposedException>(() => gmac.ComputeTag(nonce, new byte[4], tag));
        Assert.Throws<ObjectDisposedException>(() => gmac.VerifyTag(nonce, new byte[4], tag));
        Assert.Equal(16, gmac.TagSizeInBytes);
    }
}
