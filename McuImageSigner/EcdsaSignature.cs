using System.Formats.Asn1;

namespace McuImageSigner;

/// <summary>ECDSA P-256 signatures made outside this library.</summary>
public static class EcdsaSignature
{
    private const int ScalarLength = 32;

    /// <summary>
    /// Returns the DER form that MCUboot images carry. Accepts a DER signature, returned unchanged,
    /// or the 64 byte r||s form that Azure Key Vault and Managed HSM return.
    /// </summary>
    /// <param name="signature">DER or r||s signature.</param>
    public static byte[] ToDer(ReadOnlySpan<byte> signature)
    {
        if (IsDer(signature))
        {
            return signature.ToArray();
        }

        if (signature.Length != 2 * ScalarLength)
        {
            throw new McuImageException(
                "Not an ECDSA P-256 signature: expected DER or 64 bytes of r||s.");
        }

        AsnWriter writer = new(AsnEncodingRules.DER);

        using (writer.PushSequence())
        {
            WriteScalar(writer, signature[..ScalarLength]);
            WriteScalar(writer, signature[ScalarLength..]);
        }

        return writer.Encode();
    }

    // The r||s form of a DER signature, for Windows CNG.
    internal static bool TryFromDer(ReadOnlySpan<byte> signature, out byte[] raw)
    {
        raw = [];

        if (!IsDer(signature))
        {
            return false;
        }

        AsnReader sequence = new AsnReader(signature.ToArray(), AsnEncodingRules.DER).ReadSequence();
        byte[] result = new byte[2 * ScalarLength];

        for (int end = ScalarLength; end <= result.Length; end += ScalarLength)
        {
            ReadOnlySpan<byte> scalar = Compat.TrimLeadingZeros(sequence.ReadIntegerBytes().Span);
            scalar.CopyTo(result.AsSpan(end - scalar.Length));
        }

        raw = result;
        return true;
    }

    // Strict: both integers fit P-256 and nothing, such as padding, follows them.
    private static bool IsDer(ReadOnlySpan<byte> signature)
    {
        try
        {
            AsnReader outer = new(signature.ToArray(), AsnEncodingRules.DER);
            AsnReader sequence = outer.ReadSequence();
            bool valid = IsScalar(sequence.ReadIntegerBytes().Span) && IsScalar(sequence.ReadIntegerBytes().Span);
            return valid && !sequence.HasData && !outer.HasData;
        }
        catch (AsnContentException)
        {
            return false;
        }
    }

    // A positive integer of at most 32 significant bytes, in two's complement.
    private static bool IsScalar(ReadOnlySpan<byte> value) =>
        (value[0] & 0x80) == 0
        && Compat.TrimLeadingZeros(value).Length is > 0 and <= ScalarLength;

    private static void WriteScalar(AsnWriter writer, ReadOnlySpan<byte> value)
    {
        ReadOnlySpan<byte> trimmed = Compat.TrimLeadingZeros(value);

        if (trimmed.IsEmpty)
        {
            throw new McuImageException("Not an ECDSA P-256 signature: r or s is zero.");
        }

        writer.WriteIntegerUnsigned(trimmed);
    }
}
