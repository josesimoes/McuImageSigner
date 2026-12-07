using System.Formats.Asn1;
using System.Security.Cryptography;

namespace McuImageSigner;

// The DER structures of RSA and P-256 keys: PKCS#1, SEC1, PKCS#8 and SubjectPublicKeyInfo.
internal static class KeyDer
{
    private const string RsaOid = "1.2.840.113549.1.1.1";
    private const string EcOid = "1.2.840.10045.2.1";
    private const string P256Oid = "1.2.840.10045.3.1.7";
    private const int ScalarLength = 32;

    private static readonly Asn1Tag CurveTag = new(TagClass.ContextSpecific, 0, true);
    private static readonly Asn1Tag PointTag = new(TagClass.ContextSpecific, 1, true);

    public static RSAParameters ReadRsa(string label, byte[] der)
    {
        switch (label)
        {
            case "RSA PRIVATE KEY":
                return ReadRsaPrivateKey(der);

            case "RSA PUBLIC KEY":
                return ReadRsaPublicKey(der);

            case "PRIVATE KEY":
                AsnReader info = Sequence(der);
                info.ReadInteger();
                Expect(info.ReadSequence(), RsaOid);
                return ReadRsaPrivateKey(info.ReadOctetString());

            case "PUBLIC KEY":
                AsnReader publicInfo = Sequence(der);
                Expect(publicInfo.ReadSequence(), RsaOid);
                return ReadRsaPublicKey(publicInfo.ReadBitString(out _));

            default:
                throw new CryptographicException($"A '{label}' block does not hold an RSA key.");
        }
    }

    public static ECParameters ReadEc(string label, byte[] der)
    {
        switch (label)
        {
            case "EC PRIVATE KEY":
                return ReadEcPrivateKey(der, false);

            case "PRIVATE KEY":
                AsnReader info = Sequence(der);
                info.ReadInteger();
                AsnReader algorithm = info.ReadSequence();
                Expect(algorithm, EcOid);
                CheckCurve(algorithm.ReadObjectIdentifier());
                return ReadEcPrivateKey(info.ReadOctetString(), true);

            case "PUBLIC KEY":
                AsnReader publicInfo = Sequence(der);
                AsnReader publicAlgorithm = publicInfo.ReadSequence();
                Expect(publicAlgorithm, EcOid);
                CheckCurve(publicAlgorithm.ReadObjectIdentifier());
                return Parameters(ReadPoint(publicInfo.ReadBitString(out _)), null);

            default:
                throw new CryptographicException($"A '{label}' block does not hold an EC key.");
        }
    }

    public static byte[] WriteRsaPublicKey(RSAParameters key)
    {
        AsnWriter writer = new(AsnEncodingRules.DER);

        using (writer.PushSequence())
        {
            WriteInteger(writer, key.Modulus!);
            WriteInteger(writer, key.Exponent!);
        }

        return writer.Encode();
    }

    public static byte[] WritePkcs8(RSAParameters key)
    {
        AsnWriter inner = new(AsnEncodingRules.DER);
        byte[][] values =
            [key.Modulus!, key.Exponent!, key.D!, key.P!, key.Q!, key.DP!, key.DQ!, key.InverseQ!];

        using (inner.PushSequence())
        {
            inner.WriteInteger(0);

            foreach (byte[] value in values)
            {
                WriteInteger(inner, value);
            }
        }

        AsnWriter writer = new(AsnEncodingRules.DER);

        using (writer.PushSequence())
        {
            writer.WriteInteger(0);

            using (writer.PushSequence())
            {
                writer.WriteObjectIdentifier(RsaOid);
                writer.WriteNull();
            }

            writer.WriteOctetString(inner.Encode());
        }

        return writer.Encode();
    }

    public static byte[] WritePkcs8(ECParameters key)
    {
        AsnWriter inner = new(AsnEncodingRules.DER);
        byte[] point = [0x04, .. key.Q.X!, .. key.Q.Y!];

        using (inner.PushSequence())
        {
            inner.WriteInteger(1);
            inner.WriteOctetString(key.D!);

            using (inner.PushSequence(PointTag))
            {
                inner.WriteBitString(point);
            }
        }

        AsnWriter writer = new(AsnEncodingRules.DER);

        using (writer.PushSequence())
        {
            writer.WriteInteger(0);

            using (writer.PushSequence())
            {
                writer.WriteObjectIdentifier(EcOid);
                writer.WriteObjectIdentifier(P256Oid);
            }

            writer.WriteOctetString(inner.Encode());
        }

        return writer.Encode();
    }

    private static AsnReader Sequence(byte[] der) => new AsnReader(der, AsnEncodingRules.DER).ReadSequence();

    private static void Expect(AsnReader algorithm, string oid)
    {
        if (algorithm.ReadObjectIdentifier() != oid)
        {
            throw new CryptographicException("The key uses another algorithm.");
        }
    }

    private static RSAParameters ReadRsaPublicKey(byte[] der)
    {
        AsnReader key = Sequence(der);

        return new RSAParameters { Modulus = ReadInteger(key), Exponent = ReadInteger(key) };
    }

    private static RSAParameters ReadRsaPrivateKey(byte[] der)
    {
        AsnReader key = Sequence(der);
        key.ReadInteger();

        byte[] modulus = ReadInteger(key);
        byte[] exponent = ReadInteger(key);

        // CNG wants D as long as the modulus and the CRT values half as long.
        int half = (modulus.Length + 1) / 2;

        return new RSAParameters
        {
            Modulus = modulus,
            Exponent = exponent,
            D = PadLeft(ReadInteger(key), modulus.Length),
            P = PadLeft(ReadInteger(key), half),
            Q = PadLeft(ReadInteger(key), half),
            DP = PadLeft(ReadInteger(key), half),
            DQ = PadLeft(ReadInteger(key), half),
            InverseQ = PadLeft(ReadInteger(key), half),
        };
    }

    // The curve is optional here only inside PKCS#8, which has named it already.
    private static ECParameters ReadEcPrivateKey(byte[] der, bool curveKnown)
    {
        AsnReader key = Sequence(der);
        key.ReadInteger();
        byte[] d = key.ReadOctetString();

        if (key.HasData && key.PeekTag().HasSameClassAndValue(CurveTag))
        {
            CheckCurve(key.ReadSequence(CurveTag).ReadObjectIdentifier());
        }
        else if (!curveKnown)
        {
            throw new CryptographicException("The EC key does not name its curve.");
        }

        if (!key.HasData || !key.PeekTag().HasSameClassAndValue(PointTag))
        {
            throw new McuImageException(
                "The EC key does not include its public key, which .NET Framework needs.");
        }

        // Padded only now, so that a longer key is reported by its curve.
        return Parameters(
            ReadPoint(key.ReadSequence(PointTag).ReadBitString(out _)), PadLeft(d, ScalarLength));
    }

    private static void CheckCurve(string oid)
    {
        if (oid != P256Oid)
        {
            throw SigningKey.Unsupported("an elliptic curve other than P-256");
        }
    }

    private static ECPoint ReadPoint(byte[] point) =>
        point.Length == 1 + (2 * ScalarLength) && point[0] == 0x04
            ? new ECPoint
            {
                X = point.AsSpan(1, ScalarLength).ToArray(),
                Y = point.AsSpan(1 + ScalarLength).ToArray(),
            }
            : throw new CryptographicException("Not an uncompressed P-256 point.");

    private static ECParameters Parameters(ECPoint point, byte[]? d) =>
        new() { Curve = ECCurve.NamedCurves.nistP256, Q = point, D = d };

    private static byte[] ReadInteger(AsnReader reader) =>
        Compat.TrimLeadingZeros(reader.ReadIntegerBytes().Span).ToArray();

    private static void WriteInteger(AsnWriter writer, byte[] value) =>
        writer.WriteIntegerUnsigned(Compat.TrimLeadingZeros(value));

    private static byte[] PadLeft(byte[] value, int length)
    {
        if (value.Length > length)
        {
            throw new CryptographicException("A key value is too long.");
        }

        byte[] padded = new byte[length];
        value.CopyTo(padded, length - value.Length);
        return padded;
    }
}
