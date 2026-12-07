using System.Globalization;
using System.Text.RegularExpressions;

namespace McuImageSigner;

/// <summary>Image version as stored in the MCUboot image header.</summary>
public readonly record struct ImageVersion(byte Major, byte Minor, ushort Revision, uint Build)
{
    // Same grammar as imgtool's version.py: maj[.min[.rev[+build]]], without leading zeros.
    private static readonly Regex Pattern =
        new(@"^([1-9][0-9]*|0)(\.([1-9][0-9]*|0)(\.([1-9][0-9]*|0)(\+([1-9][0-9]*|0))?)?)?\z");

    /// <summary>Parses a version of the form maj.min.rev+build, later parts optional.</summary>
    public static ImageVersion Parse(string text) =>
        TryParse(text, out ImageVersion version)
            ? version
            : throw new McuImageException(
                $"Invalid version number '{text}', should be maj.min.rev+build with later parts optional " +
                "(limits: 255.255.65535+4294967295).");

    /// <summary>Parses a version, returning false when it is not valid.</summary>
    public static bool TryParse(string? text, out ImageVersion version)
    {
        version = default;

        if (text is null)
        {
            return false;
        }

        Match match = Pattern.Match(text);

        if (!match.Success
            || !TryPart(match.Groups[1], byte.MaxValue, out uint major)
            || !TryPart(match.Groups[3], byte.MaxValue, out uint minor)
            || !TryPart(match.Groups[5], ushort.MaxValue, out uint revision)
            || !TryPart(match.Groups[7], uint.MaxValue, out uint build))
        {
            return false;
        }

        version = new ImageVersion((byte)major, (byte)minor, (ushort)revision, build);
        return true;
    }

    /// <inheritdoc/>
    public override string ToString() => $"{Major}.{Minor}.{Revision}+{Build}";

    // A missing part is 0.
    private static bool TryPart(Group group, uint max, out uint value)
    {
        value = 0;

        return !group.Success
            || (uint.TryParse(group.Value, NumberStyles.None, CultureInfo.InvariantCulture, out value)
                && value <= max);
    }
}
