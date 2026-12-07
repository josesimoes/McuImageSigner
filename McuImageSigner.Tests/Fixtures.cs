using System.Text.Json;

namespace McuImageSigner.Tests;

public sealed record GoldenCase(
    string Name,
    string Input,
    string? Expected,
    int HeaderSize,
    int Align,
    int? MaxAlign,
    string Version,
    long SlotSize,
    bool PadHeader,
    string? Key)
{
    /// <summary>Public key file that goes with <see cref="Key"/>.</summary>
    public string? PublicKey => Key?.Replace(".pem", "-public.pem");

    public ImageSigningOptions Options => new()
    {
        Version = ImageVersion.Parse(Version),
        HeaderSize = HeaderSize,
        SlotSize = SlotSize,
        Align = Align,
        MaxAlign = MaxAlign,
        PadHeader = PadHeader,
    };
}

public sealed record Manifest(
    string Imgtool,
    string Passphrase,
    GoldenCase[] Cases,
    Dictionary<string, bool> Versions);

/// <summary>Golden vectors written by tools/golden/generate.py.</summary>
internal static class Fixtures
{
    public static Manifest Manifest { get; } = JsonSerializer.Deserialize<Manifest>(
        File.ReadAllText(PathOf("manifest.json")),
        JsonSerializerOptions.Web)!;

    public static string PathOf(string name) => Path.Combine(AppContext.BaseDirectory, "Fixtures", name);

    public static byte[] Bytes(string name) => File.ReadAllBytes(PathOf(name));

    /// <summary>The bytes from start up to end; .NET Framework cannot slice arrays with ranges.</summary>
    public static byte[] Part(byte[] data, int start, int end) => data.AsSpan(start, end - start).ToArray();

    public static byte[] Hex(string text) =>
        [.. Enumerable.Range(0, text.Length / 2).Select(i => Convert.ToByte(text.Substring(2 * i, 2), 16))];

    public static SigningKey Key(string name = "test-key.pem") => SigningKey.Load(PathOf(name));
}
