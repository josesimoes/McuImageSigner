using System.Buffers.Binary;

namespace McuImageSigner.Tests;

[TestClass]
public class GoldenTests
{
    public static IEnumerable<object[]> CaseNames => Fixtures.Manifest.Cases.Select(c => new object[] { c.Name });

    [TestMethod]
    [DynamicData(nameof(CaseNames))]
    public void SignMatchesImgtool(string name)
    {
        GoldenCase golden = Fixtures.Manifest.Cases.Single(c => c.Name == name);
        byte[] input = Fixtures.Bytes(golden.Input);
        using SigningKey? key = golden.Key is null ? null : Fixtures.Key(golden.Key);

        if (golden.Expected is null)
        {
            McuImageException error = Assert.ThrowsExactly<McuImageException>(
                () => ImageSigner.Sign(input, golden.Options, key));
            Assert.Contains("exceeds requested size", error.Message);
            return;
        }

        byte[] expected = Fixtures.Bytes(golden.Expected);
        byte[] actual = ImageSigner.Sign(input, golden.Options, key);

        if (key is null)
        {
            CollectionAssert.AreEqual(expected, actual);
            return;
        }

        // Everything but the randomised signature. A DER signature also varies in length, and so do
        // the lengths of its record and of the TLV area; an RSA signature does not.
        bool fixedLength = key.Type != KeyType.EcdsaP256;
        int tlvOffset = golden.PadHeader ? golden.HeaderSize + input.Length : input.Length;
        int signatureOffset = tlvOffset + 4 + 36 + 36;

        CollectionAssert.AreEqual(Fixtures.Part(expected, 0, tlvOffset), Fixtures.Part(actual, 0, tlvOffset), "header and body");
        CollectionAssert.AreEqual(
            Fixtures.Part(expected, tlvOffset, tlvOffset + 2),
            Fixtures.Part(actual, tlvOffset, tlvOffset + 2),
            "TLV magic");
        int compared = signatureOffset + (fixedLength ? 4 : 2);
        CollectionAssert.AreEqual(
            Fixtures.Part(expected, tlvOffset + 4, compared),
            Fixtures.Part(actual, tlvOffset + 4, compared),
            "SHA256 and KEYHASH records, signature record header");
        Assert.AreEqual((byte)key.SignatureType, actual[signatureOffset]);

        if (fixedLength)
        {
            Assert.HasCount(expected.Length, actual);
            CollectionAssert.AreEqual(
                Fixtures.Part(expected, tlvOffset, tlvOffset + 4),
                Fixtures.Part(actual, tlvOffset, tlvOffset + 4),
                "TLV area header");
        }

        foreach (byte[] image in new[] { expected, actual })
        {
            int length = BinaryPrimitives.ReadUInt16LittleEndian(image.AsSpan(signatureOffset + 2));
            Assert.AreEqual(image.Length, signatureOffset + 4 + length);
            Assert.AreEqual(
                image.Length - tlvOffset,
                BinaryPrimitives.ReadUInt16LittleEndian(image.AsSpan(tlvOffset + 2)));

            ImageVerification result = ImageVerifier.Verify(image, key);
            Assert.AreEqual(VerifyResult.Ok, result.Result);
            Assert.AreEqual(golden.Options.Version, result.Version);
        }
    }

    [TestMethod]
    public void VersionParsingMatchesImgtool()
    {
        foreach (KeyValuePair<string, bool> version in Fixtures.Manifest.Versions)
        {
            Assert.AreEqual(version.Value, ImageVersion.TryParse(version.Key, out _), $"'{version.Key}'");
        }
    }

    [TestMethod]
    [DataRow("test-key.pem", "getpub.c")]
    [DataRow("rsa-key.pem", "getpub-rsa2048.c")]
    [DataRow("rsa3072-key.pem", "getpub-rsa3072.c")]
    public void CSourceMatchesImgtoolGetpub(string keyFile, string source)
    {
        using SigningKey key = Fixtures.Key(keyFile);

        Assert.AreEqual(File.ReadAllText(Fixtures.PathOf(source)), key.ToCSource());
    }
}
