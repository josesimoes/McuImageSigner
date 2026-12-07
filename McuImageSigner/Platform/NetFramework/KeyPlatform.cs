using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace McuImageSigner;

// Key handling on .NET Framework, which has no PEM or PKCS#8 support, with Windows CNG.
internal static class KeyPlatform
{
    private const string EncryptedLabel = "ENCRYPTED PRIVATE KEY";

    private static readonly Regex Pem = new(
        @"-----BEGIN (?<label>[A-Z0-9 ]+)-----(?<data>[A-Za-z0-9+/=\s]*)-----END \k<label>-----");

    public static bool TryFindPem(string pem, int start, out PemBlock block)
    {
        Match match = Pem.Match(pem, start);

        block = match.Success
            ? new PemBlock(
                match.Groups["label"].Value,
                match.Value,
                match.Groups["data"].Value,
                match.Index + match.Length)
            : default;
        return match.Success;
    }

    // Throws CryptographicException or ArgumentException when the block holds something else.
    public static AsymmetricAlgorithm Import(KeyFamily family, PemBlock block, string? passphrase)
    {
        try
        {
            byte[] der = Convert.FromBase64String(block.Base64);
            string label = block.Label;

            if (label == EncryptedLabel)
            {
                der = EncryptedPkcs8.Decrypt(der, passphrase!);
                label = "PRIVATE KEY";
            }

            if (family == KeyFamily.Rsa)
            {
                return CreateRsa(KeyDer.ReadRsa(label, der));
            }

            return CreateEcdsa(KeyDer.ReadEc(label, der));
        }
        catch (Exception ex) when (ex is AsnContentException or FormatException or OverflowException)
        {
            throw new CryptographicException("The key could not be decoded.", ex);
        }
    }

    // Keys made by RSACng and ECDsaCng themselves cannot be exported, hence the explicit CngKey.
    public static ECDsa GenerateEcdsa()
    {
        using CngKey key = CngKey.Create(CngAlgorithm.ECDsaP256, null, Exportable());
        return new ECDsaCng(key);
    }

    public static RSA GenerateRsa(int size)
    {
        CngKeyCreationParameters parameters = Exportable();
        parameters.Parameters.Add(new CngProperty("Length", BitConverter.GetBytes(size), CngPropertyOptions.None));

        using CngKey key = CngKey.Create(new CngAlgorithm("RSA"), null, parameters);
        return new RSACng(key);
    }

    public static byte[] ExportSubjectPublicKeyInfo(ECDsa ecdsa)
    {
        // Import and generation only produce P-256 keys.
        ECPoint point = ecdsa.ExportParameters(false).Q;
        return [.. EcdsaKey.P256SpkiPrefix, .. point.X!, .. point.Y!];
    }

    public static byte[] ExportRsaPublicKey(RSA rsa) => KeyDer.WriteRsaPublicKey(rsa.ExportParameters(false));

    // PKCS#8 PEM, without a final newline.
    public static string ExportPrivateKeyPem(AsymmetricAlgorithm algorithm, string? passphrase)
    {
        byte[] der = algorithm is RSA rsa
            ? KeyDer.WritePkcs8(rsa.ExportParameters(true))
            : KeyDer.WritePkcs8(((ECDsa)algorithm).ExportParameters(true));

        return passphrase is null
            ? ToPem("PRIVATE KEY", der)
            : ToPem(EncryptedLabel, EncryptedPkcs8.Encrypt(der, passphrase));
    }

    public static byte[] Sign(ECDsa ecdsa, ReadOnlySpan<byte> data) =>
        EcdsaSignature.ToDer(ecdsa.SignData(data.ToArray(), HashAlgorithmName.SHA256));

    public static bool Verify(ECDsa ecdsa, ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature) =>
        EcdsaSignature.TryFromDer(signature, out byte[] raw)
        && ecdsa.VerifyData(data.ToArray(), raw, HashAlgorithmName.SHA256);

    public static byte[] Sign(RSA rsa, ReadOnlySpan<byte> data) =>
        rsa.SignData(data.ToArray(), HashAlgorithmName.SHA256, RSASignaturePadding.Pss);

    public static bool Verify(RSA rsa, ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature) =>
        rsa.VerifyData(data.ToArray(), signature.ToArray(), HashAlgorithmName.SHA256, RSASignaturePadding.Pss);

    private static CngKeyCreationParameters Exportable() =>
        new() { ExportPolicy = CngExportPolicies.AllowPlaintextExport };

    private static RSA CreateRsa(RSAParameters parameters)
    {
        RSACng rsa = new();

        try
        {
            rsa.ImportParameters(parameters);
        }
        catch
        {
            rsa.Dispose();
            throw;
        }

        return rsa;
    }

    private static ECDsa CreateEcdsa(ECParameters parameters)
    {
        ECDsaCng ecdsa = new();

        try
        {
            ecdsa.ImportParameters(parameters);
        }
        catch
        {
            ecdsa.Dispose();
            throw;
        }

        return ecdsa;
    }

    private static string ToPem(string label, byte[] der)
    {
        const int LineLength = 64;
        string base64 = Convert.ToBase64String(der);
        StringBuilder pem = new();
        pem.Append($"-----BEGIN {label}-----\n");

        for (int i = 0; i < base64.Length; i += LineLength)
        {
            pem.Append(base64, i, Math.Min(LineLength, base64.Length - i)).Append('\n');
        }

        return pem.Append($"-----END {label}-----").ToString();
    }
}
