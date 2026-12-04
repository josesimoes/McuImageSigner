using System.Security.Cryptography;

namespace McuImageSigner;

// An ECDSA P-256 key.
internal sealed class EcdsaKey : SigningKey
{
    private const int P256SpkiLength = 91;

    // DER of SubjectPublicKeyInfo for an uncompressed P-256 point, up to the 0x04 point marker.
    private static readonly byte[] P256SpkiPrefix = Convert.FromHexString(
        "3059301306072A8648CE3D020106082A8648CE3D03010703420004");

    private readonly ECDsa _ecdsa;

    public EcdsaKey(ECDsa ecdsa, bool hasPrivateKey)
        : base(ecdsa, KeyType.EcdsaP256, ecdsa.ExportSubjectPublicKeyInfo(), hasPrivateKey)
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

        return _ecdsa.VerifyData(
            data,
            signature[..(signature[1] + 2)],
            HashAlgorithmName.SHA256,
            DSASignatureFormat.Rfc3279DerSequence);
    }

    public override byte[] NormalizeSignature(ReadOnlySpan<byte> signature) => EcdsaSignature.ToDer(signature);

    private protected override byte[] SignData(ReadOnlySpan<byte> data) =>
        _ecdsa.SignData(data, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);
}
