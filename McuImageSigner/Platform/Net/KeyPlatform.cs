using System.Security.Cryptography;

namespace McuImageSigner;

// Key handling with the .NET base class library.
internal static class KeyPlatform
{
    public static bool TryFindPem(string pem, int start, out PemBlock block)
    {
        ReadOnlySpan<char> text = pem.AsSpan(start);

        if (!PemEncoding.TryFind(text, out PemFields fields))
        {
            block = default;
            return false;
        }

        block = new PemBlock(
            text[fields.Label].ToString(),
            text[fields.Location].ToString(),
            text[fields.Base64Data].ToString(),
            start + fields.Location.End.GetOffset(text.Length));
        return true;
    }

    // Throws CryptographicException or ArgumentException when the block holds something else.
    public static AsymmetricAlgorithm Import(KeyFamily family, PemBlock block, string? passphrase)
    {
        AsymmetricAlgorithm algorithm = family == KeyFamily.Rsa ? RSA.Create() : ECDsa.Create();

        try
        {
            if (passphrase is null)
            {
                algorithm.ImportFromPem(block.Text);
            }
            else
            {
                algorithm.ImportFromEncryptedPem(block.Text, passphrase);
            }
        }
        catch
        {
            algorithm.Dispose();
            throw;
        }

        return algorithm;
    }

    public static ECDsa GenerateEcdsa() => ECDsa.Create(ECCurve.NamedCurves.nistP256);

    public static RSA GenerateRsa(int size) => RSA.Create(size);

    public static byte[] ExportSubjectPublicKeyInfo(ECDsa ecdsa) => ecdsa.ExportSubjectPublicKeyInfo();

    public static byte[] ExportRsaPublicKey(RSA rsa) => rsa.ExportRSAPublicKey();

    // PKCS#8 PEM, without a final newline.
    public static string ExportPrivateKeyPem(AsymmetricAlgorithm algorithm, string? passphrase) =>
        passphrase is null
            ? algorithm.ExportPkcs8PrivateKeyPem()
            : algorithm.ExportEncryptedPkcs8PrivateKeyPem(
                passphrase,
                new PbeParameters(PbeEncryptionAlgorithm.Aes256Cbc, HashAlgorithmName.SHA256, 100_000));

    public static byte[] Sign(ECDsa ecdsa, ReadOnlySpan<byte> data) =>
        ecdsa.SignData(data, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);

    public static bool Verify(ECDsa ecdsa, ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature) =>
        ecdsa.VerifyData(data, signature, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);

    public static byte[] Sign(RSA rsa, ReadOnlySpan<byte> data) =>
        rsa.SignData(data.ToArray(), HashAlgorithmName.SHA256, RSASignaturePadding.Pss);

    public static bool Verify(RSA rsa, ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature) =>
        rsa.VerifyData(data, signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);
}
