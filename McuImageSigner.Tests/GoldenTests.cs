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
        using SigningKey? key = golden.Signed ? Fixtures.Key() : null;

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

        // Everything but the randomised signature, and the TLV area length that varies with it.
        int tlvOffset = golden.PadHeader ? golden.HeaderSize + input.Length : input.Length;
        int signatureOffset = tlvOffset + 4 + 36 + 36;

        CollectionAssert.AreEqual(expected[..tlvOffset], actual[..tlvOffset], "header and body");
        CollectionAssert.AreEqual(
            expected[tlvOffset..(tlvOffset + 2)], actual[tlvOffset..(tlvOffset + 2)], "TLV magic");
        CollectionAssert.AreEqual(
            expected[(tlvOffset + 4)..(signatureOffset + 2)],
            actual[(tlvOffset + 4)..(signatureOffset + 2)],
            "SHA256 and KEYHASH records, signature record type");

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
        foreach ((string text, bool valid) in Fixtures.Manifest.Versions)
        {
            Assert.AreEqual(valid, ImageVersion.TryParse(text, out _), $"'{text}'");
        }
    }

    [TestMethod]
    public void CSourceMatchesImgtoolGetpub()
    {
        using SigningKey key = Fixtures.Key();

        Assert.AreEqual(File.ReadAllText(Fixtures.PathOf("getpub.c")), key.ToCSource());
    }
}
