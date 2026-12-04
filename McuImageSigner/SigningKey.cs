using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Text;

namespace McuImageSigner;

/// <summary>An ECDSA P-256 key, private or public only, as imgtool reads and writes it.</summary>
public sealed class SigningKey : IDisposable
{
    private const int P256SpkiLength = 91;

    // DER of SubjectPublicKeyInfo for an uncompressed P-256 point, up to the 0x04 point marker.
    private static readonly byte[] P256SpkiPrefix = Convert.FromHexString(
        "3059301306072A8648CE3D020106082A8648CE3D03010703420004");

    private readonly ECDsa _ecdsa;
    private readonly byte[] _publicKey;

    private SigningKey(ECDsa ecdsa, bool hasPrivateKey)
    {
        _ecdsa = ecdsa;
        HasPrivateKey = hasPrivateKey;
        _publicKey = ecdsa.ExportSubjectPublicKeyInfo();

        if (_publicKey.Length != P256SpkiLength || !_publicKey.AsSpan().StartsWith(P256SpkiPrefix))
        {
            ecdsa.Dispose();
            throw Unsupported("an elliptic curve other than P-256");
        }
    }

    /// <summary>Whether this key can sign.</summary>
    public bool HasPrivateKey { get; }

    /// <summary>The public key in DER SubjectPublicKeyInfo form, as embedded in MCUboot.</summary>
    public ReadOnlyMemory<byte> PublicKey => _publicKey;

    /// <summary>SHA-256 of <see cref="PublicKey"/>, the value of the KEYHASH TLV.</summary>
    public byte[] PublicKeyHash => SHA256.HashData(_publicKey);

    /// <summary>Generates a new key pair.</summary>
    public static SigningKey Generate() => new(ECDsa.Create(ECCurve.NamedCurves.nistP256), true);

    /// <summary>Loads a PEM key file.</summary>
    /// <param name="path">SEC1, PKCS#8, encrypted PKCS#8 or public key PEM file.</param>
    /// <param name="passphrase">Called only when the key is encrypted.</param>
    public static SigningKey Load(string path, Func<string?>? passphrase = null) =>
        FromPem(File.ReadAllText(path), passphrase);

    /// <summary>Loads a key from PEM text.</summary>
    public static SigningKey FromPem(string pem, Func<string?>? passphrase = null)
    {
        if (pem.Contains("Proc-Type:", StringComparison.Ordinal))
        {
            throw new McuImageException(
                "Legacy OpenSSL encrypted PEM (Proc-Type) is not supported. Convert the key to encrypted PKCS#8.");
        }

        ReadOnlySpan<char> remaining = pem;

        while (PemEncoding.TryFind(remaining, out PemFields fields))
        {
            string label = remaining[fields.Label].ToString();
            string block = remaining[fields.Location].ToString();

            switch (label)
            {
                case "EC PARAMETERS":
                    remaining = remaining[fields.Location.End..];
                    continue;

                case "PRIVATE KEY":
                case "EC PRIVATE KEY":
                    return Import(block, null, true);

                case "ENCRYPTED PRIVATE KEY":
                    string secret = passphrase?.Invoke()
                        ?? throw new McuImageException("The key is encrypted and no passphrase was provided.");
                    return Import(block, secret, true);

                case "PUBLIC KEY":
                    return Import(block, null, false);

                case "RSA PRIVATE KEY":
                case "RSA PUBLIC KEY":
                    throw Unsupported("RSA");

                default:
                    throw new McuImageException($"Unsupported PEM block '{label}'.");
            }
        }

        throw new McuImageException("No PEM encoded key found.");
    }

    /// <summary>Signs the data with SHA-256, returning a DER signature.</summary>
    public byte[] Sign(ReadOnlySpan<byte> data)
    {
        if (!HasPrivateKey)
        {
            throw new McuImageException("Signing requires a private key, but this is a public key.");
        }

        return _ecdsa.SignData(data, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);
    }

    /// <summary>Verifies a DER signature, ignoring the zero padding older images carry.</summary>
    public bool Verify(ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature)
    {
        if (signature.Length < 2 || signature[1] + 2 > signature.Length)
        {
            return false;
        }

        return _ecdsa.VerifyData(
            data,
            signature[..(signature[1] + 2)],
            HashAlgorithmName.SHA256,
            DSASignatureFormat.Rfc3279DerSequence);
    }

    /// <summary>Returns the private key as unencrypted or encrypted PKCS#8 PEM.</summary>
    public string ExportPrivateKeyPem(string? passphrase = null)
    {
        if (!HasPrivateKey)
        {
            throw new McuImageException("This is a public key, there is no private key to export.");
        }

        string pem = passphrase is null
            ? _ecdsa.ExportPkcs8PrivateKeyPem()
            : _ecdsa.ExportEncryptedPkcs8PrivateKeyPem(
                passphrase,
                new PbeParameters(PbeEncryptionAlgorithm.Aes256Cbc, HashAlgorithmName.SHA256, 100_000));

        return pem + "\n";
    }

    /// <summary>The public key as C source, the same text as <c>imgtool getpub --lang c</c>.</summary>
    public string ToCSource()
    {
        StringBuilder text = new();
        text.Append("/* Autogenerated by imgtool.py, do not edit. */\n");
        text.Append("const unsigned char ecdsa_pub_key[] = {");

        for (int i = 0; i < _publicKey.Length; i++)
        {
            text.Append(i % 8 == 0 ? "\n    " : " ");
            text.Append($"0x{_publicKey[i]:x2},");
        }

        text.Append("\n};\n");
        text.Append($"const unsigned int ecdsa_pub_key_len = {_publicKey.Length};\n");
        return text.ToString();
    }

    /// <inheritdoc/>
    public void Dispose() => _ecdsa.Dispose();

    private static SigningKey Import(string pem, string? passphrase, bool isPrivate)
    {
        ECDsa ecdsa = ECDsa.Create();

        try
        {
            if (passphrase is null)
            {
                ecdsa.ImportFromPem(pem);
            }
            else
            {
                ecdsa.ImportFromEncryptedPem(pem, passphrase);
            }
        }
        catch (Exception ex) when (ex is CryptographicException or ArgumentException)
        {
            ecdsa.Dispose();

            string? other = DescribeAlgorithm(pem, passphrase);

            if (other is not null)
            {
                throw Unsupported(other);
            }

            throw new McuImageException(
                passphrase is null
                    ? "The key could not be read."
                    : "The key could not be read: wrong passphrase or unsupported key type.",
                ex);
        }

        return new SigningKey(ecdsa, isPrivate);
    }

    // Names the algorithm of a key that is not an EC key, for a clear error message.
    private static string? DescribeAlgorithm(string pem, string? passphrase)
    {
        try
        {
            if (passphrase is not null)
            {
                using RSA rsa = RSA.Create();
                rsa.ImportFromEncryptedPem(pem, passphrase);
                return "RSA";
            }

            PemFields fields = PemEncoding.Find(pem);
            byte[] der = Convert.FromBase64String(pem[fields.Base64Data]);
            AsnReader outer = new AsnReader(der, AsnEncodingRules.DER).ReadSequence();

            // PKCS#8 starts with a version integer, SubjectPublicKeyInfo does not.
            if (outer.PeekTag().HasSameClassAndValue(Asn1Tag.Integer))
            {
                outer.ReadInteger();
            }

            return outer.ReadSequence().ReadObjectIdentifier() switch
            {
                "1.2.840.113549.1.1.1" => "RSA",
                "1.3.101.112" => "Ed25519",
                "1.3.101.110" => "X25519",
                _ => null,
            };
        }
        catch (Exception ex) when (ex is CryptographicException or AsnContentException
            or FormatException or ArgumentException)
        {
            return null;
        }
    }

    private static McuImageException Unsupported(string what) =>
        new($"Unsupported key: {what}. Only ECDSA P-256 is supported.");
}
