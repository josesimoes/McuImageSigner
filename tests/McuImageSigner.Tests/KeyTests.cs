namespace McuImageSigner.Tests;

[TestClass]
public class KeyTests
{
    [TestMethod]
    [DataRow("test-key.pem", true)]
    [DataRow("test-key-sec1.pem", true)]
    [DataRow("test-key-public.pem", false)]
    public void LoadsEveryPemForm(string file, bool isPrivate)
    {
        using SigningKey reference = Fixtures.Key();
        using SigningKey key = Fixtures.Key(file);

        Assert.AreEqual(isPrivate, key.HasPrivateKey);
        CollectionAssert.AreEqual(reference.PublicKey.ToArray(), key.PublicKey.ToArray());
    }

    [TestMethod]
    public void LoadsKeyEncryptedByImgtool()
    {
        using SigningKey reference = Fixtures.Key();
        using SigningKey key = SigningKey.Load(
            Fixtures.PathOf("test-key-encrypted.pem"), () => Fixtures.Manifest.Passphrase);

        CollectionAssert.AreEqual(reference.PublicKey.ToArray(), key.PublicKey.ToArray());
        Assert.IsTrue(key.HasPrivateKey);
    }

    [TestMethod]
    public void EncryptedKeyNeedsTheRightPassphrase()
    {
        string path = Fixtures.PathOf("test-key-encrypted.pem");

        McuImageException missing = Assert.ThrowsExactly<McuImageException>(() => SigningKey.Load(path));
        Assert.Contains("no passphrase", missing.Message);

        McuImageException wrong = Assert.ThrowsExactly<McuImageException>(() => SigningKey.Load(path, () => "wrong"));
        Assert.Contains("wrong passphrase", wrong.Message);
    }

    [TestMethod]
    [DataRow("rsa-key.pem", "RSA")]
    [DataRow("ed25519-key.pem", "Ed25519")]
    [DataRow("p384-key.pem", "other than P-256")]
    public void RejectsOtherKeyTypes(string file, string expected)
    {
        McuImageException error = Assert.ThrowsExactly<McuImageException>(() => Fixtures.Key(file));

        Assert.Contains(expected, error.Message);
    }

    [TestMethod]
    [DataRow(null)]
    [DataRow("secret")]
    public void GeneratedKeyRoundTrips(string? passphrase)
    {
        using SigningKey key = SigningKey.Generate();
        using SigningKey loaded = SigningKey.FromPem(key.ExportPrivateKeyPem(passphrase), () => passphrase);

        CollectionAssert.AreEqual(key.PublicKey.ToArray(), loaded.PublicKey.ToArray());
        Assert.IsTrue(loaded.Verify([1, 2, 3], loaded.Sign([1, 2, 3])));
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
    public void RejectsTextWithoutKey()
    {
        Assert.ThrowsExactly<McuImageException>(() => SigningKey.FromPem("not a key"));
    }
}
