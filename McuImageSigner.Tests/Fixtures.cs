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
    public string? PublicKey => Key?.Replace(".pem", "-public.pem", StringComparison.Ordinal);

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

    public static SigningKey Key(string name = "test-key.pem") => SigningKey.Load(PathOf(name));
}
