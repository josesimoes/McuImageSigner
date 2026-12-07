using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Text;

namespace McuImageSigner;

// Encrypted PKCS#8 with PBES2: PBKDF2, then AES or triple DES in CBC mode.
internal static class EncryptedPkcs8
{
    private const string Pbes2Oid = "1.2.840.113549.1.5.13";
    private const string Pbkdf2Oid = "1.2.840.113549.1.5.12";
    private const string HmacSha1Oid = "1.2.840.113549.2.7";
    private const string HmacSha256Oid = "1.2.840.113549.2.9";
    private const string HmacSha384Oid = "1.2.840.113549.2.10";
    private const string HmacSha512Oid = "1.2.840.113549.2.11";
    private const string Aes128Oid = "2.16.840.1.101.3.4.1.2";
    private const string Aes192Oid = "2.16.840.1.101.3.4.1.22";
    private const string Aes256Oid = "2.16.840.1.101.3.4.1.42";
    private const string TripleDesOid = "1.2.840.113549.3.7";
    private const int Iterations = 100_000;

    public static byte[] Decrypt(byte[] der, string passphrase)
    {
        AsnReader info = new AsnReader(der, AsnEncodingRules.DER).ReadSequence();
        AsnReader algorithm = info.ReadSequence();
        Require(algorithm.ReadObjectIdentifier() == Pbes2Oid);
        byte[] data = info.ReadOctetString();

        AsnReader pbes2 = algorithm.ReadSequence();
        AsnReader derivation = pbes2.ReadSequence();
        Require(derivation.ReadObjectIdentifier() == Pbkdf2Oid);
        AsnReader pbkdf2 = derivation.ReadSequence();
        byte[] salt = pbkdf2.ReadOctetString();
        Require(pbkdf2.TryReadInt32(out int iterations) && iterations > 0);

        // An optional key length, which the cipher already implies, comes before the optional hash.
        if (pbkdf2.HasData && pbkdf2.PeekTag().HasSameClassAndValue(Asn1Tag.Integer))
        {
            pbkdf2.ReadInteger();
        }

        HashAlgorithmName hash = HashAlgorithmName.SHA1;

        if (pbkdf2.HasData)
        {
            string prf = pbkdf2.ReadSequence().ReadObjectIdentifier();
            hash = prf switch
            {
                HmacSha1Oid => HashAlgorithmName.SHA1,
                HmacSha256Oid => HashAlgorithmName.SHA256,
                HmacSha384Oid => HashAlgorithmName.SHA384,
                HmacSha512Oid => HashAlgorithmName.SHA512,
                _ => throw Unsupported(),
            };
        }

        AsnReader encryption = pbes2.ReadSequence();
        string cipherOid = encryption.ReadObjectIdentifier();
        byte[] iv = encryption.ReadOctetString();
        int keyLength = cipherOid switch
        {
            Aes128Oid => 16,
            Aes192Oid or TripleDesOid => 24,
            Aes256Oid => 32,
            _ => throw Unsupported(),
        };

        using SymmetricAlgorithm cipher = cipherOid == TripleDesOid ? TripleDES.Create() : Aes.Create();
        using ICryptoTransform decryptor = cipher.CreateDecryptor(
            DeriveKey(passphrase, salt, iterations, hash, keyLength), iv);
        return decryptor.TransformFinalBlock(data, 0, data.Length);
    }

    // AES-256 and SHA-256, what the .NET build writes.
    public static byte[] Encrypt(byte[] pkcs8, string passphrase)
    {
        byte[] salt = new byte[16];
        byte[] iv = new byte[16];

        using (RandomNumberGenerator random = RandomNumberGenerator.Create())
        {
            random.GetBytes(salt);
            random.GetBytes(iv);
        }

        using Aes aes = Aes.Create();
        using ICryptoTransform encryptor = aes.CreateEncryptor(
            DeriveKey(passphrase, salt, Iterations, HashAlgorithmName.SHA256, 32), iv);
        byte[] data = encryptor.TransformFinalBlock(pkcs8, 0, pkcs8.Length);

        AsnWriter writer = new(AsnEncodingRules.DER);

        using (writer.PushSequence())
        {
            using (writer.PushSequence())
            {
                writer.WriteObjectIdentifier(Pbes2Oid);

                using (writer.PushSequence())
                {
                    using (writer.PushSequence())
                    {
                        writer.WriteObjectIdentifier(Pbkdf2Oid);

                        using (writer.PushSequence())
                        {
                            writer.WriteOctetString(salt);
                            writer.WriteInteger(Iterations);

                            using (writer.PushSequence())
                            {
                                writer.WriteObjectIdentifier(HmacSha256Oid);
                                writer.WriteNull();
                            }
                        }
                    }

                    using (writer.PushSequence())
                    {
                        writer.WriteObjectIdentifier(Aes256Oid);
                        writer.WriteOctetString(iv);
                    }
                }
            }

            writer.WriteOctetString(data);
        }

        return writer.Encode();
    }

    private static byte[] DeriveKey(
        string passphrase, byte[] salt, int iterations, HashAlgorithmName hash, int length)
    {
        using Rfc2898DeriveBytes derive = new(Encoding.UTF8.GetBytes(passphrase), salt, iterations, hash);
        return derive.GetBytes(length);
    }

    private static void Require(bool condition)
    {
        if (!condition)
        {
            throw Unsupported();
        }
    }

    private static CryptographicException Unsupported() => new("Unsupported key encryption.");
}
