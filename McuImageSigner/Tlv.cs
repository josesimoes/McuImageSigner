using System.Buffers.Binary;

namespace McuImageSigner;

/// <summary>Types of the TLV records that follow the image.</summary>
public enum TlvType : byte
{
    /// <summary>SHA-256 of the public key.</summary>
    KeyHash = 0x01,

    /// <summary>SHA-256 of header, image and protected TLVs.</summary>
    Sha256 = 0x10,

    /// <summary>RSA-2048 PSS signature.</summary>
    Rsa2048 = 0x20,

    /// <summary>DER encoded ECDSA signature.</summary>
    EcdsaSignature = 0x22,

    /// <summary>RSA-3072 PSS signature.</summary>
    Rsa3072 = 0x23,
}

/// <summary>A TLV record.</summary>
public readonly record struct Tlv(TlvType Type, ReadOnlyMemory<byte> Value);

/// <summary>Layout of the TLV areas.</summary>
public static class TlvArea
{
    /// <summary>Magic of the unprotected TLV area.</summary>
    public const ushort InfoMagic = 0x6907;

    /// <summary>Magic of the protected TLV area.</summary>
    public const ushort ProtectedInfoMagic = 0x6908;

    // Length of both the area info header and each record header.
    internal const int HeaderLength = 4;

    /// <summary>Builds an unprotected TLV area from the given records.</summary>
    public static byte[] Build(IReadOnlyList<Tlv> records)
    {
        if (records is null)
        {
            throw new ArgumentNullException(nameof(records));
        }

        int total = HeaderLength + records.Sum(r => HeaderLength + r.Value.Length);

        if (total > ushort.MaxValue)
        {
            throw new McuImageException("TLV area is too large.");
        }

        byte[] area = new byte[total];
        BinaryPrimitives.WriteUInt16LittleEndian(area, InfoMagic);
        BinaryPrimitives.WriteUInt16LittleEndian(area.AsSpan(2), (ushort)total);

        int offset = HeaderLength;

        foreach (Tlv record in records)
        {
            area[offset] = (byte)record.Type;
            BinaryPrimitives.WriteUInt16LittleEndian(area.AsSpan(offset + 2), (ushort)record.Value.Length);
            record.Value.Span.CopyTo(area.AsSpan(offset + HeaderLength));
            offset += HeaderLength + record.Value.Length;
        }

        return area;
    }
}
