namespace McuImageSigner;

/// <summary>
/// An image with its header, ready to be signed. Created by <see cref="ImageSigner.Prepare"/>.
/// </summary>
public sealed class PreparedImage
{
    private readonly byte[] _payload;
    private readonly byte[] _digest;
    private readonly long _slotSize;
    private readonly int _trailer;

    internal PreparedImage(byte[] payload, long slotSize, int trailer)
    {
        _payload = payload;
        _digest = Compat.Sha256(payload);
        _slotSize = slotSize;
        _trailer = trailer;
    }

    /// <summary>Header and body, the data the signature covers.</summary>
    public ReadOnlyMemory<byte> Payload => _payload;

    /// <summary>SHA-256 of <see cref="Payload"/>, what an external signer signs.</summary>
    public ReadOnlyMemory<byte> Digest => _digest;

    /// <summary>Creates an image with only the hash.</summary>
    public byte[] Complete() => Build([]);

    /// <summary>Signs with a private key and creates the image.</summary>
    public byte[] Complete(SigningKey privateKey)
    {
        if (privateKey is null)
        {
            throw new ArgumentNullException(nameof(privateKey));
        }

        return Complete(privateKey, privateKey.Sign(_payload));
    }

    /// <summary>Creates an image with a signature made elsewhere, after checking it.</summary>
    /// <param name="publicKey">Key the signature must verify against.</param>
    /// <param name="signature">
    /// Signature of <see cref="Payload"/>: DER or r||s for ECDSA, the PSS signature for RSA.
    /// </param>
    public byte[] Complete(SigningKey publicKey, ReadOnlySpan<byte> signature)
    {
        if (publicKey is null)
        {
            throw new ArgumentNullException(nameof(publicKey));
        }

        byte[] value = publicKey.NormalizeSignature(signature);

        if (!publicKey.Verify(_payload, value))
        {
            throw new McuImageException(
                "The signature does not verify with the public key. Check the key, and that the input " +
                "and options are the ones the digest was made from.");
        }

        return Build(
        [
            new Tlv(TlvType.KeyHash, publicKey.PublicKeyHash),
            new Tlv(publicKey.SignatureType, value),
        ]);
    }

    private byte[] Build(Tlv[] signatureRecords)
    {
        byte[] image = [.. _payload, .. TlvArea.Build([new Tlv(TlvType.Sha256, _digest), .. signatureRecords])];

        if (_slotSize > 0 && image.Length + (long)_trailer > _slotSize)
        {
            throw new McuImageException(
                $"Image size (0x{image.Length:x}) + trailer (0x{_trailer:x}) exceeds " +
                $"requested size 0x{_slotSize:x}");
        }

        return image;
    }
}
