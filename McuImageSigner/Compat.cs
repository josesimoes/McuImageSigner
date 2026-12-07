using System.Security.Cryptography;

namespace McuImageSigner;

// What .NET has built in and .NET Framework does not.
internal static class Compat
{
    public static byte[] Sha256(ReadOnlySpan<byte> data)
    {
#if NET
        return SHA256.HashData(data);
#else
        using SHA256 sha = SHA256.Create();
        return sha.ComputeHash(data.ToArray());
#endif
    }

    public static ReadOnlySpan<byte> TrimLeadingZeros(ReadOnlySpan<byte> value)
    {
        int start = 0;

        while (start < value.Length && value[start] == 0)
        {
            start++;
        }

        return value[start..];
    }
}
