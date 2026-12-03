using System.Buffers.Binary;

namespace McuImageSigner;

/// <summary>The 32 byte little-endian header at the start of an MCUboot image.</summary>
public readonly record struct ImageHeader(
    uint LoadAddress,
    ushort HeaderSize,
    ushort ProtectedTlvSize,
    uint ImageSize,
    uint Flags,
    ImageVersion Version)
{
    /// <summary>Magic number identifying an MCUboot image.</summary>
    public const uint Magic = 0x96f3b83d;

    /// <summary>Size of the header structure, and the minimum header area size.</summary>
    public const int Length = 32;

    /// <summary>Writes the header to the first <see cref="Length"/> bytes of the destination.</summary>
    public void Write(Span<byte> destination)
    {
        BinaryPrimitives.WriteUInt32LittleEndian(destination, Magic);
        BinaryPrimitives.WriteUInt32LittleEndian(destination[4..], LoadAddress);
        BinaryPrimitives.WriteUInt16LittleEndian(destination[8..], HeaderSize);
        BinaryPrimitives.WriteUInt16LittleEndian(destination[10..], ProtectedTlvSize);
        BinaryPrimitives.WriteUInt32LittleEndian(destination[12..], ImageSize);
        BinaryPrimitives.WriteUInt32LittleEndian(destination[16..], Flags);
        destination[20] = Version.Major;
        destination[21] = Version.Minor;
        BinaryPrimitives.WriteUInt16LittleEndian(destination[22..], Version.Revision);
        BinaryPrimitives.WriteUInt32LittleEndian(destination[24..], Version.Build);
        BinaryPrimitives.WriteUInt32LittleEndian(destination[28..], 0);
    }

    /// <summary>Reads a header. Returns false if the data is too short or the magic does not match.</summary>
    public static bool TryRead(ReadOnlySpan<byte> source, out ImageHeader header)
    {
        header = default;

        if (source.Length < Length || BinaryPrimitives.ReadUInt32LittleEndian(source) != Magic)
        {
            return false;
        }

        header = new ImageHeader(
            BinaryPrimitives.ReadUInt32LittleEndian(source[4..]),
            BinaryPrimitives.ReadUInt16LittleEndian(source[8..]),
            BinaryPrimitives.ReadUInt16LittleEndian(source[10..]),
            BinaryPrimitives.ReadUInt32LittleEndian(source[12..]),
            BinaryPrimitives.ReadUInt32LittleEndian(source[16..]),
            new ImageVersion(
                source[20],
                source[21],
                BinaryPrimitives.ReadUInt16LittleEndian(source[22..]),
                BinaryPrimitives.ReadUInt32LittleEndian(source[24..])));
        return true;
    }
}
