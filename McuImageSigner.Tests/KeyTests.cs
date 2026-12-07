namespace McuImageSigner.Tests;

[TestClass]
public class KeyTests
{
    [TestMethod]
    [DataRow("test-key.pem", "test-key.pem", true)]
    [DataRow("test-key-sec1.pem", "test-key.pem", true)]
    [DataRow("test-key-public.pem", "test-key.pem", false)]
    [DataRow("rsa-key-pkcs1.pem", "rsa-key.pem", true)]
    [DataRow("rsa-key-public.pem", "rsa-key.pem", false)]
    [DataRow("rsa-key-pkcs1-public.pem", "rsa-key.pem", false)]
    [DataRow("rsa3072-key-pkcs1.pem", "rsa3072-key.pem", true)]
    [DataRow("rsa3072-key-public.pem", "rsa3072-key.pem", false)]
    [DataRow("rsa3072-key-pkcs1-public.pem", "rsa3072-key.pem", false)]
    public void LoadsEveryPemForm(string file, string referenceFile, bool isPrivate)
    {
        using SigningKey reference = Fixtures.Key(referenceFile);
        using SigningKey key = Fixtures.Key(file);

        Assert.AreEqual(isPrivate, key.HasPrivateKey);
        CollectionAssert.AreEqual(reference.PublicKey.ToArray(), key.PublicKey.ToArray());
    }

    [TestMethod]
    [DataRow("test-key")]
    [DataRow("rsa-key")]
    [DataRow("rsa3072-key")]
    public void LoadsKeyEncryptedByImgtool(string name)
    {
        using SigningKey reference = Fixtures.Key($"{name}.pem");
        using SigningKey key = SigningKey.Load(
            Fixtures.PathOf($"{name}-encrypted.pem"), () => Fixtures.Manifest.Passphrase);

        CollectionAssert.AreEqual(reference.PublicKey.ToArray(), key.PublicKey.ToArray());
        Assert.IsTrue(key.HasPrivateKey);
    }

    [TestMethod]
    [DataRow("test-key-encrypted.pem")]
    [DataRow("rsa-key-encrypted.pem")]
    public void EncryptedKeyNeedsTheRightPassphrase(string file)
    {
        string path = Fixtures.PathOf(file);

        McuImageException missing = Assert.ThrowsExactly<McuImageException>(() => SigningKey.Load(path));
        Assert.Contains("no passphrase", missing.Message);

        McuImageException wrong = Assert.ThrowsExactly<McuImageException>(() => SigningKey.Load(path, () => "wrong"));
        Assert.Contains("wrong passphrase", wrong.Message);
    }

    [TestMethod]
    [DataRow("rsa4096-key.pem", "RSA-4096")]
    [DataRow("ed25519-key.pem", "Ed25519")]
    [DataRow("p384-key.pem", "other than P-256")]
    public void RejectsOtherKeyTypes(string file, string expected)
    {
        McuImageException error = Assert.ThrowsExactly<McuImageException>(() => Fixtures.Key(file));

        Assert.Contains(expected, error.Message);
    }

    [TestMethod]
    [DataRow(KeyType.EcdsaP256, null)]
    [DataRow(KeyType.EcdsaP256, "secret")]
    [DataRow(KeyType.Rsa2048, null)]
    [DataRow(KeyType.Rsa2048, "secret")]
    [DataRow(KeyType.Rsa3072, null)]
    public void GeneratedKeyRoundTrips(KeyType type, string? passphrase)
    {
        using SigningKey key = SigningKey.Generate(type);
        using SigningKey loaded = SigningKey.FromPem(key.ExportPrivateKeyPem(passphrase), () => passphrase);

        Assert.AreEqual(type, loaded.Type);
        CollectionAssert.AreEqual(key.PublicKey.ToArray(), loaded.PublicKey.ToArray());
        Assert.IsTrue(loaded.Verify([1, 2, 3], loaded.Sign([1, 2, 3])));
    }

    [TestMethod]
    [DataRow("rsa-key.pem", KeyType.Rsa2048, TlvType.Rsa2048)]
    [DataRow("rsa3072-key.pem", KeyType.Rsa3072, TlvType.Rsa3072)]
    public void RsaSignaturesHaveNoPadding(string file, KeyType type, TlvType signatureType)
    {
        using SigningKey key = Fixtures.Key(file);
        byte[] signature = key.Sign([1, 2, 3]);

        Assert.AreEqual(type, key.Type);
        Assert.AreEqual(signatureType, key.SignatureType);
        Assert.IsTrue(key.Verify([1, 2, 3], signature));
        Assert.IsFalse(key.Verify([1, 2, 3], [.. signature, 0]));
        Assert.IsFalse(key.Verify([1, 2, 4], signature));
    }

    [TestMethod]
    public void PublicKeyCannotSign()
    {
        using SigningKey key = Fixtures.Key("test-key-public.pem");

        Assert.ThrowsExactly<McuImageException>(() => key.Sign([1]));
    }

    [TestMethod]
    public void SignaturePaddingIsIgnored()
    {
        using SigningKey key = Fixtures.Key();
        byte[] padded = [.. key.Sign([1, 2, 3]), 0, 0];

        Assert.IsTrue(key.Verify([1, 2, 3], padded));
        Assert.IsFalse(key.Verify([1, 2, 3], [0x30]));
    }

    [TestMethod]
    public void LibraryIsStrongNamed()
    {
        Assert.IsNotEmpty(typeof(SigningKey).Assembly.GetName().GetPublicKeyToken()!);
    }

    [TestMethod]
    public void RejectsTextWithoutKey()
    {
        Assert.ThrowsExactly<McuImageException>(() => SigningKey.FromPem("not a key"));
    }
}
