# McuImageSigner

Signs and verifies [MCUboot](https://github.com/mcu-tools/mcuboot) images from .NET code, with ECDSA
P-256, RSA-2048 or RSA-3072. Output matches Python `imgtool` 2.1.0 byte for byte, except for the
signature itself, which is randomised by design.

For a command line, install the [mcusign](https://www.nuget.org/packages/mcusign) tool instead.

```bash
dotnet add package McuImageSigner
```

The package targets .NET 10 and .NET Framework 4.7.2, and its assembly is strong-named.

## Sign an image

```csharp
using McuImageSigner;

using SigningKey key = SigningKey.Load("signing-key.pem");

ImageSigningOptions options = new()
{
    Version = ImageVersion.Parse("1.2.3+4"),
    HeaderSize = 0x400,
    SlotSize = 0x40000,
    Align = 4,
    PadHeader = true,
};

byte[] image = ImageSigner.Sign(File.ReadAllBytes("firmware.bin"), options, key);
File.WriteAllBytes("firmware-signed.bin", image);
```

For an encrypted key, pass a function that returns the passphrase:
`SigningKey.Load(path, () => passphrase)`. A null key creates an image with only the hash.

Images, keys and options that can't be processed throw `McuImageException`.

## Verify an image

```csharp
ImageVerification result = ImageVerifier.Verify(image, key);

if (result.Result == VerifyResult.Ok)
{
    Console.WriteLine(result.Version);
}
```

A public key is enough. With a null key only the hash is checked.

## Sign elsewhere

When the private key is in a vault or an HSM, prepare the image, have the digest signed and complete
the image with the signature. The signature is verified before the image is created.

```csharp
using SigningKey publicKey = SigningKey.Load("public.pem");

PreparedImage prepared = ImageSigner.Prepare(input, options);
byte[] signature = await SignDigestAsync(prepared.Digest.ToArray()); // your signer
byte[] image = prepared.Complete(publicKey, signature);
```

- ECDSA: DER, or the 64 byte r||s form that Azure Key Vault returns (`ES256`).
- RSA: PSS with SHA-256 and a 32 byte salt (`PS256`).

If the signer hands you the public key as an `ECDsa` or `RSA` object, on .NET 10 turn it into a
`SigningKey` with:

```csharp
using SigningKey publicKey = SigningKey.FromPem(ecdsa.ExportSubjectPublicKeyInfoPem());
```

## Keys

`SigningKey.Generate` creates a key, `ExportPrivateKeyPem` writes it as PKCS#8, optionally encrypted,
and `ToCSource` returns the public key as C source for the bootloader.

## .NET Framework

The .NET Framework build behaves like the .NET one, except that:

- it runs on Windows only;
- an EC private key must include its public key, as keys made by imgtool, OpenSSL and .NET do;
- encrypted keys must use PBES2 with AES or triple DES.

## License

MIT. See [NOTICE](https://github.com/josesimoes/McuImageSigner/blob/main/NOTICE) for the credit to
imgtool.
