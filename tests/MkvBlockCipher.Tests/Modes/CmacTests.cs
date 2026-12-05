using MkvBlockCipher.Modes;
using Xunit;

namespace MkvBlockCipher.Tests.Modes;

public sealed class CmacTests
{
    private const string Rfc4493Key = "2b7e151628aed2a6abf7158809cf4f3c";

    private const string Message =
        "6bc1bee22e409f96e93d7e117393172a" +
        "ae2d8a571e03ac9c9eb76fac45af8e51" +
        "30c81c46a35ce411e5fbc1191a0a52ef" +
        "f69f2445df4f9b17ad2b417be66c3710";

    private const string Aes192Key = "8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b";
    private const string Aes256Key = "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4";

    private static string MessagePrefix(int bytes) => Message[..(bytes * 2)];

    private static byte[] ComputeFullTag(byte[] key, byte[] data, int tagBytes = 16)
    {
        AesTestEngine engine = new();
        byte[] k1 = new byte[16];
        byte[] k2 = new byte[16];
        Cmac.DeriveSubkeys(engine, key, k1, k2);
        byte[] tag = new byte[tagBytes];
        Cmac.ComputeTag(engine, key, k1, k2, data, tag);
        return tag;
    }

    // RFC 4493 section 4, AES-128, copied without change.
    [Fact]
    public void Subkeys_match_rfc4493()
    {
        byte[] k1 = new byte[16];
        byte[] k2 = new byte[16];
        Cmac.DeriveSubkeys(new AesTestEngine(), Convert.FromHexString(Rfc4493Key), k1, k2);
        Assert.Equal(Convert.FromHexString("fbeed618357133667c85e08f7236a8de"), k1);
        Assert.Equal(Convert.FromHexString("f7ddac306ae266ccf90bc11ee46d513b"), k2);
    }

    [Theory]
    [InlineData(Rfc4493Key, 0, "bb1d6929e95937287fa37d129b756746")]
    [InlineData(Rfc4493Key, 16, "070a16b46b4d4144f79bdd9dd04a287c")]
    [InlineData(Rfc4493Key, 40, "dfa66747de9ae63030ca32611497c827")]
    [InlineData(Rfc4493Key, 64, "51f0bebf7e3b9d92fc49741779363cfe")]
    public void Core_matches_rfc4493_examples(string keyHex, int messageBytes, string tagHex)
    {
        byte[] tag = ComputeFullTag(Convert.FromHexString(keyHex), Convert.FromHexString(MessagePrefix(messageBytes)));
        Assert.Equal(Convert.FromHexString(tagHex), tag);
    }

    // AES-192 and AES-256 example values from the NIST CSRC AES-CMAC examples; the third message is 20 bytes.
    [Theory]
    [InlineData(Aes192Key, 0, "d17ddf46adaacde531cac483de7a9367")]
    [InlineData(Aes192Key, 16, "9e99a7bf31e710900662f65e617c5184")]
    [InlineData(Aes192Key, 20, "3d75c194ed96070444a9fa7ec740ecf8")]
    [InlineData(Aes192Key, 64, "a1d5df0eed790f794d77589659f39a11")]
    [InlineData(Aes256Key, 0, "028962f61b7bf89efc6b551f4667d983")]
    [InlineData(Aes256Key, 16, "28a7023f452e8f82bd4bf28d8c37c35c")]
    [InlineData(Aes256Key, 20, "156727dc0878944a023c1fe03bad6d93")]
    [InlineData(Aes256Key, 64, "e1992190549f6ed5696a2c056c315410")]
    public void Core_matches_nist_aes192_aes256_examples(string keyHex, int messageBytes, string tagHex)
    {
        byte[] tag = ComputeFullTag(Convert.FromHexString(keyHex), Convert.FromHexString(MessagePrefix(messageBytes)));
        Assert.Equal(Convert.FromHexString(tagHex), tag);
    }

    [Fact]
    public void Truncated_tag_is_prefix_of_full_tag()
    {
        byte[] tag = ComputeFullTag(Convert.FromHexString(Rfc4493Key), Convert.FromHexString(MessagePrefix(40)), 8);
        Assert.Equal(Convert.FromHexString("dfa66747de9ae630"), tag);
    }

    [Theory]
    [InlineData("0000000000000000000000000000000000000000000000000000000000000001", "0000000000000000000000000000000000000000000000000000000000000002")]
    [InlineData("4000000000000000000000000000000000000000000000000000000000000000", "8000000000000000000000000000000000000000000000000000000000000000")]
    [InlineData("8000000000000000000000000000000000000000000000000000000000000000", "0000000000000000000000000000000000000000000000000000000000000425")]
    [InlineData("8000000000000000000000000000000000000000000000000000000000000001", "0000000000000000000000000000000000000000000000000000000000000427")]
    [InlineData("ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff", "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffbdb")]
    public void Double_32_bytes(string inputHex, string expectedHex)
    {
        byte[] result = new byte[32];
        Cmac.Double(Convert.FromHexString(inputHex), result);
        Assert.Equal(Convert.FromHexString(expectedHex), result);

        byte[] inPlace = Convert.FromHexString(inputHex);
        Cmac.Double(inPlace, inPlace);
        Assert.Equal(Convert.FromHexString(expectedHex), inPlace);
    }

    [Fact]
    public void Double_16_bytes_matches_rfc4493_subkey_chain()
    {
        byte[] k1 = new byte[16];
        Cmac.Double(Convert.FromHexString("7df76b0c1ab899b33e42f047b91b546f"), k1);
        Assert.Equal(Convert.FromHexString("fbeed618357133667c85e08f7236a8de"), k1);

        byte[] k2 = new byte[16];
        Cmac.Double(k1, k2);
        Assert.Equal(Convert.FromHexString("f7ddac306ae266ccf90bc11ee46d513b"), k2);
    }
}
