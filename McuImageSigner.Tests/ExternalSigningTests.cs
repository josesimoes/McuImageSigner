using System.Security.Cryptography;
using System.Text;

namespace McuImageSigner.Tests;

[TestClass]
public class ExternalSigningTests
{
    public static IEnumerable<object[]> SignedCaseNames =>
        Fixtures.Manifest.Cases.Where(c => c.Signed && c.Expected is not null).Select(c => new object[] { c.Name });

    [TestMethod]
    [DynamicData(nameof(SignedCaseNames))]
    public void MatchesImgtool(string name)
    {
        GoldenCase golden = Fixtures.Manifest.Cases.Single(c => c.Name == name);
        using SigningKey key = Fixtures.Key("test-key-public.pem");

        PreparedImage prepared = ImageSigner.Prepare(Fixtures.Bytes(golden.Input), golden.Options);

        CollectionAssert.AreEqual(Fixtures.Bytes($"{name}.digest.bin"), prepared.Digest.ToArray());
        CollectionAssert.AreEqual(Fixtures.Bytes($"{name}.payload.bin"), prepared.Payload.ToArray());

        // The whole image, signature included, from either form of imgtool's signature.
        foreach (string file in new[] { $"{name}.sig", $"{name}.rawsig" })
        {
            CollectionAssert.AreEqual(
                Fixtures.Bytes(golden.Expected!), prepared.Complete(key, Signature(file)), file);
        }
    }

    [TestMethod]
    [DataRow(
        "8000000000000000000000000000000000000000000000000000000000000001",
        "0000000000000000000000000000000000000000000000000000000000000001",
        "30260221008000000000000000000000000000000000000000000000000000000000000001020101")]
    [DataRow(
        "000000000000000000000000000000000000000000000000000000000000007F",
        "0000000000000000000000000000000000000000000000000000000000000080",
        "300702017F02020080")]
    public void ConvertsRawSignaturesToDer(string r, string s, string der)
    {
        byte[] expected = Convert.FromHexString(der);

        CollectionAssert.AreEqual(expected, EcdsaSignature.ToDer(Convert.FromHexString(r + s)));
        CollectionAssert.AreEqual(expected, EcdsaSignature.ToDer(expected));
    }

    [TestMethod]
    public void RejectsWhatIsNotASignature()
    {
        byte[] der = Convert.FromBase64String(Encoding.ASCII.GetString(Fixtures.Bytes("align1.sig")));

        byte[][] invalid =
        [
            [],
            new byte[63],
            new byte[64],
            new byte[65],
            der[..^1],
            [.. der, 0],
        ];

        foreach (byte[] signature in invalid)
        {
            Assert.ThrowsExactly<McuImageException>(
                () => EcdsaSignature.ToDer(signature), Convert.ToHexString(signature));
        }
    }

    [TestMethod]
    public void RejectsSignaturesThatDoNotVerify()
    {
        GoldenCase golden = Fixtures.Manifest.Cases.Single(c => c.Name == "h200-a4");
        byte[] input = Fixtures.Bytes(golden.Input);
        byte[] signature = Signature($"{golden.Name}.rawsig");
        using SigningKey key = Fixtures.Key("test-key-public.pem");
        using SigningKey other = Fixtures.Key("other-key.pem");
        PreparedImage prepared = ImageSigner.Prepare(input, golden.Options);

        McuImageException wrongKey = Assert.ThrowsExactly<McuImageException>(
            () => prepared.Complete(other, signature));
        Assert.Contains("does not verify", wrongKey.Message);

        PreparedImage changed = ImageSigner.Prepare(
            input, golden.Options with { Version = ImageVersion.Parse("9.0.0") });
        Assert.ThrowsExactly<McuImageException>(() => changed.Complete(key, signature));

        // A signature over the digest taken as data, so hashed twice.
        using SigningKey signer = Fixtures.Key();
        Assert.ThrowsExactly<McuImageException>(
            () => prepared.Complete(key, signer.Sign(prepared.Digest.Span)));
    }

    [TestMethod]
    public void AcceptsASignatureOfTheDigest()
    {
        using ECDsa external = ECDsa.Create();
        external.ImportFromPem(File.ReadAllText(Fixtures.PathOf("test-key.pem")));
        using SigningKey key = Fixtures.Key("test-key-public.pem");
        GoldenCase golden = Fixtures.Manifest.Cases.Single(c => c.Name == "h200-a4");
        PreparedImage prepared = ImageSigner.Prepare(Fixtures.Bytes(golden.Input), golden.Options);

        // SignHash returns r||s, as Azure Key Vault does.
        byte[] image = prepared.Complete(key, external.SignHash(prepared.Digest.ToArray()));

        Assert.AreEqual(VerifyResult.Ok, ImageVerifier.Verify(image, key).Result);
    }

    private static byte[] Signature(string file) =>
        Convert.FromBase64String(Encoding.ASCII.GetString(Fixtures.Bytes(file)));
}
