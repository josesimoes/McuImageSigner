namespace McuImageSigner;

/// <summary>Size of the swap trailer MCUboot keeps at the end of a slot.</summary>
public static class TrailerSize
{
    // imgtool defaults.
    private const int MaxSectors = 128;
    private const int DefaultMaxAlign = 8;
    private const int BootMagicLength = 16;

    /// <summary>Computes the trailer size for swap upgrades.</summary>
    /// <param name="align">Flash write size: 1, 2, 4, 8, 16 or 32.</param>
    /// <param name="maxAlign">Largest write size of the two slots; null for max(8, align).</param>
    public static int Calculate(int align, int? maxAlign = null)
    {
        if (align is not (1 or 2 or 4 or 8 or 16 or 32))
        {
            throw new McuImageException($"Invalid alignment {align}, use 1, 2, 4, 8, 16 or 32.");
        }

        if (maxAlign is not (null or 8 or 16 or 32))
        {
            throw new McuImageException($"Invalid maximum alignment {maxAlign}, use 8, 16 or 32.");
        }

        int max = maxAlign ?? Math.Max(DefaultMaxAlign, align);
        int magic = (BootMagicLength + max - 1) / max * max;

        // Swap status area, then image_ok / copy_done / swap_info / swap_size, then magic.
        return (MaxSectors * 3 * align) + (max * 4) + magic;
    }
}
