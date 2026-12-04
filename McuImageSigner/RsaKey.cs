using System.Security.Cryptography;

namespace McuImageSigner;

// An RSA key of a size MCUboot accepts.
internal sealed class RsaKey : SigningKey
{
    private readonly RSA _rsa;

    public RsaKey(RSA rsa, bool hasPrivateKey)
        : base(rsa, TypeOf(rsa), rsa.ExportRSAPublicKey(), hasPrivateKey)
    {
        _rsa = rsa;
    }

    public override TlvType SignatureType => Type == KeyType.Rsa2048 ? TlvType.Rsa2048 : TlvType.Rsa3072;

    private protected override string CName => "rsa";

    private int SignatureLength => _rsa.KeySize / 8;

    // PSS in .NET uses a salt as long as the hash, 32 bytes, which is what MCUboot expects.
    public override bool Verify(ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature) =>
        signature.Length == SignatureLength
        && _rsa.VerifyData(data, signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);

    public override byte[] NormalizeSignature(ReadOnlySpan<byte> signature) =>
        signature.Length == SignatureLength
            ? signature.ToArray()
            : throw new McuImageException(
                $"Not an RSA-{_rsa.KeySize} signature: expected {SignatureLength} bytes.");

    private protected override byte[] SignData(ReadOnlySpan<byte> data) =>
        _rsa.SignData(data, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);

    private static KeyType TypeOf(RSA rsa)
    {
        int size = rsa.KeySize;

        switch (size)
        {
            case 2048:
                return KeyType.Rsa2048;

            case 3072:
                return KeyType.Rsa3072;

            default:
                rsa.Dispose();
                throw Unsupported($"RSA-{size}");
        }
    }
}
