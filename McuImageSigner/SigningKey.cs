using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Text;

namespace McuImageSigner;

/// <summary>Key types that can sign MCUboot images.</summary>
public enum KeyType
{
    /// <summary>ECDSA on curve P-256.</summary>
    EcdsaP256,

    /// <summary>RSA with a 2048 bit modulus.</summary>
    Rsa2048,

    /// <summary>RSA with a 3072 bit modulus.</summary>
    Rsa3072,
}

/// <summary>
/// An ECDSA P-256, RSA-2048 or RSA-3072 key, private or public only, as imgtool reads and writes it.
/// </summary>
public abstract class SigningKey : IDisposable
{
    private readonly AsymmetricAlgorithm _algorithm;
    private readonly byte[] _publicKey;

    private protected SigningKey(
        AsymmetricAlgorithm algorithm, KeyType type, byte[] publicKey, bool hasPrivateKey)
    {
        _algorithm = algorithm;
        _publicKey = publicKey;
        Type = type;
        HasPrivateKey = hasPrivateKey;
    }

    /// <summary>Algorithm and size of the key.</summary>
    public KeyType Type { get; }

    /// <summary>Whether this key can sign.</summary>
    public bool HasPrivateKey { get; }

    /// <summary>
    /// The public key as embedded in MCUboot, in DER: SubjectPublicKeyInfo for ECDSA, PKCS#1
    /// RSAPublicKey for RSA.
    /// </summary>
    public ReadOnlyMemory<byte> PublicKey => _publicKey;

    /// <summary>SHA-256 of <see cref="PublicKey"/>, the value of the KEYHASH TLV.</summary>
    public byte[] PublicKeyHash => SHA256.HashData(_publicKey);

    /// <summary>Type of the TLV that holds a signature made with this key.</summary>
    public abstract TlvType SignatureType { get; }

    // Start of the C identifiers imgtool uses for the public key.
    private protected abstract string CName { get; }

    /// <summary>Generates a new key pair.</summary>
    public static SigningKey Generate(KeyType type = KeyType.EcdsaP256) => type switch
    {
        KeyType.EcdsaP256 => new EcdsaKey(ECDsa.Create(ECCurve.NamedCurves.nistP256), true),
        KeyType.Rsa2048 => new RsaKey(RSA.Create(2048), true),
        KeyType.Rsa3072 => new RsaKey(RSA.Create(3072), true),
        _ => throw new ArgumentOutOfRangeException(nameof(type)),
    };

    /// <summary>Loads a PEM key file.</summary>
    /// <param name="path">SEC1, PKCS#1, PKCS#8, encrypted PKCS#8 or public key PEM file.</param>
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
                    return Import(block, null, true, CreateEcdsa, CreateRsa);

                case "EC PRIVATE KEY":
                    return Import(block, null, true, CreateEcdsa);

                case "RSA PRIVATE KEY":
                    return Import(block, null, true, CreateRsa);

                case "ENCRYPTED PRIVATE KEY":
                    string secret = passphrase?.Invoke()
                        ?? throw new McuImageException("The key is encrypted and no passphrase was provided.");
                    return Import(block, secret, true, CreateEcdsa, CreateRsa);

                case "PUBLIC KEY":
                    return Import(block, null, false, CreateEcdsa, CreateRsa);

                case "RSA PUBLIC KEY":
                    return Import(block, null, false, CreateRsa);

                default:
                    throw new McuImageException($"Unsupported PEM block '{label}'.");
            }
        }

        throw new McuImageException("No PEM encoded key found.");
    }

    /// <summary>
    /// Signs the data with SHA-256: a DER signature for ECDSA, a PSS signature with a 32 byte salt
    /// for RSA.
    /// </summary>
    public byte[] Sign(ReadOnlySpan<byte> data)
    {
        if (!HasPrivateKey)
        {
            throw new McuImageException("Signing requires a private key, but this is a public key.");
        }

        return SignData(data);
    }

    /// <summary>Verifies a signature of the data.</summary>
    public abstract bool Verify(ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature);

    /// <summary>
    /// Returns a signature made elsewhere in the form MCUboot images carry. For ECDSA see
    /// <see cref="EcdsaSignature.ToDer"/>; an RSA signature is only checked for its length.
    /// </summary>
    public abstract byte[] NormalizeSignature(ReadOnlySpan<byte> signature);

    /// <summary>Returns the private key as unencrypted or encrypted PKCS#8 PEM.</summary>
    public string ExportPrivateKeyPem(string? passphrase = null)
    {
        if (!HasPrivateKey)
        {
            throw new McuImageException("This is a public key, there is no private key to export.");
        }

        string pem = passphrase is null
            ? _algorithm.ExportPkcs8PrivateKeyPem()
            : _algorithm.ExportEncryptedPkcs8PrivateKeyPem(
                passphrase,
                new PbeParameters(PbeEncryptionAlgorithm.Aes256Cbc, HashAlgorithmName.SHA256, 100_000));

        return pem + "\n";
    }

    /// <summary>The public key as C source, the same text as <c>imgtool getpub --lang c</c>.</summary>
    public string ToCSource()
    {
        StringBuilder text = new();
        text.Append("/* Autogenerated by imgtool.py, do not edit. */\n");
        text.Append($"const unsigned char {CName}_pub_key[] = {{");

        for (int i = 0; i < _publicKey.Length; i++)
        {
            text.Append(i % 8 == 0 ? "\n    " : " ");
            text.Append($"0x{_publicKey[i]:x2},");
        }

        text.Append("\n};\n");
        text.Append($"const unsigned int {CName}_pub_key_len = {_publicKey.Length};\n");
        return text.ToString();
    }

    /// <inheritdoc/>
    public void Dispose()
    {
        _algorithm.Dispose();
        GC.SuppressFinalize(this);
    }

    private protected static McuImageException Unsupported(string what) =>
        new($"Unsupported key: {what}. Only ECDSA P-256, RSA-2048 and RSA-3072 are supported.");

    // Hashes and signs; the caller has checked that there is a private key.
    private protected abstract byte[] SignData(ReadOnlySpan<byte> data);

    // Tries each algorithm the PEM block can hold.
    private static SigningKey Import(
        string pem, string? passphrase, bool isPrivate, params ReadOnlySpan<Func<AsymmetricAlgorithm>> algorithms)
    {
        Exception? cause = null;

        foreach (Func<AsymmetricAlgorithm> create in algorithms)
        {
            AsymmetricAlgorithm algorithm = create();

            try
            {
                if (passphrase is null)
                {
                    algorithm.ImportFromPem(pem);
                }
                else
                {
                    algorithm.ImportFromEncryptedPem(pem, passphrase);
                }
            }
            catch (Exception ex) when (ex is CryptographicException or ArgumentException)
            {
                algorithm.Dispose();
                cause = ex;
                continue;
            }

            return algorithm is RSA rsa ? new RsaKey(rsa, isPrivate) : new EcdsaKey((ECDsa)algorithm, isPrivate);
        }

        string? other = passphrase is null ? DescribeAlgorithm(pem) : null;

        if (other is not null)
        {
            throw Unsupported(other);
        }

        throw new McuImageException(
            passphrase is null
                ? "The key could not be read."
                : "The key could not be read: wrong passphrase or unsupported key type.",
            cause!);
    }

    private static ECDsa CreateEcdsa() => ECDsa.Create();

    private static RSA CreateRsa() => RSA.Create();

    // Names the algorithm of a key that is neither EC nor RSA, for a clear error message.
    private static string? DescribeAlgorithm(string pem)
    {
        try
        {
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
                "1.2.840.113549.1.1.10" => "RSA-PSS",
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
}
