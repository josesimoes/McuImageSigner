namespace McuImageSigner;

/// <summary>Options of the <c>sign</c> operation, named after the imgtool arguments.</summary>
public sealed record ImageSigningOptions
{
    /// <summary>Image version.</summary>
    public required ImageVersion Version { get; init; }

    /// <summary>Size of the header area, at least 32.</summary>
    public required int HeaderSize { get; init; }

    /// <summary>Usable slot size the image and its trailer must fit in; 0 disables the check.</summary>
    public required long SlotSize { get; init; }

    /// <summary>Flash write size: 1, 2, 4, 8, 16 or 32.</summary>
    public int Align { get; init; } = 1;

    /// <summary>Largest write size of the two slots: 8, 16 or 32.</summary>
    public int? MaxAlign { get; init; }

    /// <summary>Whether to add the header area; otherwise the input must start with it zeroed.</summary>
    public bool PadHeader { get; init; }
}

/// <summary>Creates MCUboot images.</summary>
public static class ImageSigner
{
    private const byte ErasedValue = 0xff;

    /// <summary>Adds the header and TLVs to a binary.</summary>
    /// <param name="input">The raw binary.</param>
    /// <param name="options">Signing options.</param>
    /// <param name="key">Private key; null produces an image with only the hash.</param>
    public static byte[] Sign(ReadOnlySpan<byte> input, ImageSigningOptions options, SigningKey? key)
    {
        PreparedImage image = Prepare(input, options);

        return key is null ? image.Complete() : image.Complete(key);
    }

    /// <summary>
    /// Adds the header to a binary, the first half of <see cref="Sign"/>. Use it when the signature is
    /// made elsewhere: sign <see cref="PreparedImage.Digest"/>, then complete the image.
    /// </summary>
    /// <param name="input">The raw binary.</param>
    /// <param name="options">Signing options.</param>
    public static PreparedImage Prepare(ReadOnlySpan<byte> input, ImageSigningOptions options)
    {
        if (options is null)
        {
            throw new ArgumentNullException(nameof(options));
        }

        int headerSize = options.HeaderSize;

        if (headerSize is < ImageHeader.Length or > ushort.MaxValue)
        {
            throw new McuImageException(
                $"Header size must be between {ImageHeader.Length} and {ushort.MaxValue}.");
        }

        if (options.SlotSize < 0)
        {
            throw new McuImageException("Slot size cannot be negative.");
        }

        // Also validates the alignment values when there is no slot to check.
        int trailer = TrailerSize.Calculate(options.Align, options.MaxAlign);

        byte[] payload;

        if (options.PadHeader)
        {
            payload = new byte[checked(headerSize + input.Length)];
            payload.AsSpan(0, headerSize).Fill(ErasedValue);
            input.CopyTo(payload.AsSpan(headerSize));
        }
        else
        {
            if (input.Length < headerSize || Compat.TrimLeadingZeros(input[..headerSize]).Length > 0)
            {
                throw new McuImageException(
                    "Header padding was not requested and the image does not start with zeros.");
            }

            payload = input.ToArray();
        }

        new ImageHeader(0, (ushort)headerSize, 0, (uint)(payload.Length - headerSize), 0, options.Version)
            .Write(payload);

        return new PreparedImage(payload, options.SlotSize, trailer);
    }
}
