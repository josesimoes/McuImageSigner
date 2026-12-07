using System.Security.Cryptography;

namespace McuImageSigner;

// An ECDSA P-256 key.
internal sealed class EcdsaKey : SigningKey
{
    private const int P256SpkiLength = 91;

    // DER of SubjectPublicKeyInfo for an uncompressed P-256 point, up to the 0x04 point marker.
    internal static readonly byte[] P256SpkiPrefix =
    [
        0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
        0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04,
    ];

    private readonly ECDsa _ecdsa;

    public EcdsaKey(ECDsa ecdsa, bool hasPrivateKey)
        : base(ecdsa, KeyType.EcdsaP256, KeyPlatform.ExportSubjectPublicKeyInfo(ecdsa), hasPrivateKey)
    {
        _ecdsa = ecdsa;

        if (PublicKey.Length != P256SpkiLength || !PublicKey.Span.StartsWith(P256SpkiPrefix))
        {
            ecdsa.Dispose();
            throw Unsupported("an elliptic curve other than P-256");
        }
    }

    public override TlvType SignatureType => TlvType.EcdsaSignature;

    private protected override string CName => "ecdsa";

    // Ignores the zero padding older images carry after the DER signature.
    public override bool Verify(ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature)
    {
        if (signature.Length < 2 || signature[1] + 2 > signature.Length)
        {
            return false;
        }

        return KeyPlatform.Verify(_ecdsa, data, signature[..(signature[1] + 2)]);
    }

    public override byte[] NormalizeSignature(ReadOnlySpan<byte> signature) => EcdsaSignature.ToDer(signature);

    private protected override byte[] SignData(ReadOnlySpan<byte> data) => KeyPlatform.Sign(_ecdsa, data);
}
