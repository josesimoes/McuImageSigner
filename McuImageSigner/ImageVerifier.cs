using System.Buffers.Binary;
using System.Security.Cryptography;

namespace McuImageSigner;

/// <summary>Outcome of checking an image.</summary>
public enum VerifyResult
{
    /// <summary>The image is valid.</summary>
    Ok,

    /// <summary>Not an MCUboot image.</summary>
    InvalidMagic,

    /// <summary>No TLV area where the header says it is.</summary>
    InvalidTlvInfoMagic,

    /// <summary>A TLV area or record runs past the end of the image.</summary>
    MalformedTlv,

    /// <summary>The SHA256 TLV is missing or does not match the contents.</summary>
    InvalidHash,

    /// <summary>No signature is valid for the key.</summary>
    InvalidSignature,
}

/// <summary>Result of a verification. Version and digest are set only when the image is valid.</summary>
public sealed record ImageVerification(VerifyResult Result, ImageVersion? Version = null, byte[]? Digest = null);

/// <summary>Checks MCUboot images, following imgtool's <c>verify</c>.</summary>
public static class ImageVerifier
{
    /// <summary>Verifies the hash of an image and, when a key is given, its signature.</summary>
    public static ImageVerification Verify(ReadOnlySpan<byte> image, SigningKey? key)
    {
        if (!ImageHeader.TryRead(image, out ImageHeader header))
        {
            return new(VerifyResult.InvalidMagic);
        }

        long offset = header.HeaderSize + (long)header.ImageSize;

        if (!TryReadAreaInfo(image, offset, out ushort magic, out ushort total))
        {
            return new(VerifyResult.InvalidTlvInfoMagic);
        }

        if (magic == TlvArea.ProtectedInfoMagic)
        {
            offset += total;

            if (!TryReadAreaInfo(image, offset, out magic, out total))
            {
                return new(VerifyResult.InvalidTlvInfoMagic);
            }
        }

        if (magic != TlvArea.InfoMagic)
        {
            return new(VerifyResult.InvalidTlvInfoMagic);
        }

        long end = offset + total;

        if (end > image.Length)
        {
            return new(VerifyResult.MalformedTlv);
        }

        ReadOnlySpan<byte> signed = image[..(int)offset];
        byte[] digest = SHA256.HashData(signed);
        long position = offset + TlvArea.HeaderLength;
        bool hashFound = false;
        bool hashValid = true;
        bool signatureValid = false;

        while (position < end)
        {
            if (position + TlvArea.HeaderLength > end)
            {
                return new(VerifyResult.MalformedTlv);
            }

            int record = (int)position;
            TlvType type = (TlvType)image[record];
            int length = BinaryPrimitives.ReadUInt16LittleEndian(image[(record + 2)..]);

            if (position + TlvArea.HeaderLength + length > end)
            {
                return new(VerifyResult.MalformedTlv);
            }

            ReadOnlySpan<byte> value = image.Slice(record + TlvArea.HeaderLength, length);

            if (type == TlvType.Sha256)
            {
                hashFound = true;
                hashValid &= value.SequenceEqual(digest);
            }
            else if (type == TlvType.EcdsaSignature && key is not null)
            {
                signatureValid |= key.Verify(signed, value);
            }

            position += TlvArea.HeaderLength + length;
        }

        if (!hashFound || !hashValid)
        {
            return new(VerifyResult.InvalidHash);
        }

        if (key is null || signatureValid)
        {
            return new(VerifyResult.Ok, header.Version, digest);
        }

        return new(VerifyResult.InvalidSignature);
    }

    private static bool TryReadAreaInfo(ReadOnlySpan<byte> image, long offset, out ushort magic, out ushort total)
    {
        magic = 0;
        total = 0;

        if (offset + TlvArea.HeaderLength > image.Length)
        {
            return false;
        }

        magic = BinaryPrimitives.ReadUInt16LittleEndian(image[(int)offset..]);
        total = BinaryPrimitives.ReadUInt16LittleEndian(image[((int)offset + 2)..]);
        return true;
    }
}
