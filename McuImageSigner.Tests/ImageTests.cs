using System.Buffers.Binary;

namespace McuImageSigner.Tests;

[TestClass]
public class ImageTests
{
    private static readonly ImageSigningOptions Options = new()
    {
        Version = new ImageVersion(1, 2, 3, 4),
        HeaderSize = 32,
        SlotSize = 0x10000,
        PadHeader = true,
    };

    private static readonly byte[] Input = Enumerable.Range(0, 100).Select(i => (byte)i).ToArray();

    [TestMethod]
    public void VerifyReportsWrongKey()
    {
        using SigningKey key = Fixtures.Key();
        using SigningKey other = Fixtures.Key("other-key.pem");
        byte[] image = ImageSigner.Sign(Input, Options, key);

        Assert.AreEqual(VerifyResult.InvalidSignature, ImageVerifier.Verify(image, other).Result);
    }

    [TestMethod]
    public void VerifyReportsDamage()
    {
        using SigningKey key = Fixtures.Key();
        byte[] image = ImageSigner.Sign(Input, Options, key);

        byte[] body = [.. image];
        body[40] ^= 1;
        Assert.AreEqual(VerifyResult.InvalidHash, ImageVerifier.Verify(body, key).Result);

        byte[] magic = [.. image];
        magic[0] ^= 1;
        Assert.AreEqual(VerifyResult.InvalidMagic, ImageVerifier.Verify(magic, key).Result);

        byte[] tlvMagic = [.. image];
        tlvMagic[32 + Input.Length] ^= 1;
        Assert.AreEqual(VerifyResult.InvalidTlvInfoMagic, ImageVerifier.Verify(tlvMagic, key).Result);
    }

    [TestMethod]
    public void VerifyRequiresHashTlvWithKey()
    {
        using SigningKey key = Fixtures.Key();
        byte[] image = ImageSigner.Sign(Input, Options, key);
        byte[] withoutHash = [.. image.AsSpan(0, 32 + Input.Length + 4), .. image.AsSpan(32 + Input.Length + 4 + 36)];
        ushort total = BinaryPrimitives.ReadUInt16LittleEndian(image.AsSpan(32 + Input.Length + 2));
        BinaryPrimitives.WriteUInt16LittleEndian(withoutHash.AsSpan(32 + Input.Length + 2), (ushort)(total - 36));

        Assert.AreEqual(VerifyResult.InvalidHash, ImageVerifier.Verify(withoutHash, key).Result);
    }

    [TestMethod]
    public void VerifyRejectsMalformedTlvAfterValidRecords()
    {
        using SigningKey key = Fixtures.Key();
        byte[] image = ImageSigner.Sign(Input, Options, key);
        byte[] withMalformedRecord = [.. image, 0];
        int areaOffset = 32 + Input.Length;
        ushort total = BinaryPrimitives.ReadUInt16LittleEndian(image.AsSpan(areaOffset + 2));
        BinaryPrimitives.WriteUInt16LittleEndian(withMalformedRecord.AsSpan(areaOffset + 2), (ushort)(total + 1));

        Assert.AreEqual(VerifyResult.MalformedTlv, ImageVerifier.Verify(withMalformedRecord, key).Result);
    }

    [TestMethod]
    public void VerifyNeverThrowsOnTruncatedImages()
    {
        using SigningKey key = Fixtures.Key();
        byte[] image = ImageSigner.Sign(Input, Options, key);

        for (int length = 0; length < image.Length; length++)
        {
            Assert.AreNotEqual(VerifyResult.Ok, ImageVerifier.Verify(image.AsSpan(0, length), key).Result);
        }
    }

    [TestMethod]
    public void SignedImageHonoursTheSlotLimit()
    {
        // The signature length varies, so only test just outside the 70 to 72 byte range.
        using SigningKey key = Fixtures.Key();
        int withoutSignature = 32 + Input.Length + 4 + 36 + 36 + 4;
        int trailer = TrailerSize.Calculate(Options.Align);

        ImageSigner.Sign(Input, Options with { SlotSize = withoutSignature + 72 + trailer }, key);
        Assert.ThrowsExactly<McuImageException>(
            () => ImageSigner.Sign(Input, Options with { SlotSize = withoutSignature + 60 + trailer }, key));
    }

    [TestMethod]
    [DataRow("rsa-key.pem")]
    [DataRow("rsa3072-key.pem")]
    public void VerifyNeverThrowsOnTruncatedRsaImages(string keyFile)
    {
        using SigningKey key = Fixtures.Key(keyFile);
        byte[] image = ImageSigner.Sign(Input, Options, key);

        Assert.AreEqual(VerifyResult.Ok, ImageVerifier.Verify(image, key).Result);

        for (int length = 0; length < image.Length; length++)
        {
            Assert.AreNotEqual(VerifyResult.Ok, ImageVerifier.Verify(image.AsSpan(0, length), key).Result);
        }
    }

    [TestMethod]
    [DataRow(31, 1)]
    [DataRow(65536, 1)]
    [DataRow(32, 3)]
    public void RejectsBadOptions(int headerSize, int align)
    {
        Assert.ThrowsExactly<McuImageException>(
            () => ImageSigner.Sign(Input, Options with { HeaderSize = headerSize, Align = align }, null));
    }

    [TestMethod]
    public void WithoutPadHeaderTheInputMustStartWithZeros()
    {
        ImageSigningOptions options = Options with { PadHeader = false };

        Assert.ThrowsExactly<McuImageException>(() => ImageSigner.Sign(Input, options, null));
        Assert.ThrowsExactly<McuImageException>(() => ImageSigner.Sign(new byte[16], options, null));
    }
}
