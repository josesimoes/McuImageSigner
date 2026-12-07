# McuImageSigner

`mcusign` signs [MCUboot](https://github.com/mcu-tools/mcuboot) images in .NET, replacing Python
`imgtool` for ECDSA P-256, RSA-2048 and RSA-3072. Output matches imgtool 2.1.0 byte for byte, except
for the signature itself, which is randomised by design.

## Install

`mcusign` is a .NET tool and needs .NET 10 or later.

```bash
dotnet tool install --global mcusign
```

To update it:

```bash
dotnet tool update --global mcusign
```

To sign from your own .NET code instead, reference the
[McuImageSigner](https://www.nuget.org/packages/McuImageSigner) library package.

## Usage

Run `mcusign --help`, or `mcusign <command> --help`, to list all options. Command and option names
follow imgtool, so existing scripts mostly need only the program name changed.

### Create a signing key

Do this once per product or release channel. The result is a private key in PEM format, of type
`ecdsa-p256`, `rsa-2048` or `rsa-3072`. A bootloader is built for one key type and size, so pick the
one yours is configured for; nanoFramework's accepts `ecdsa-p256` only. Keep the key out of source
control: anyone who has it can sign firmware your devices accept.

```bash
mcusign keygen -k signing-key.pem -t ecdsa-p256
```

Add `-p` to protect the key with a passphrase. An existing file is only overwritten with `--force`.

### Embed the public key in the bootloader

MCUboot checks signatures with a public key compiled into it. Export that key as C source and add
the file to the bootloader build. A bootloader only accepts images signed with the matching private
key, so changing the key means updating the bootloader too.

```bash
mcusign getpub -k signing-key.pem --lang c -o signing_pub_key.c
```

### Sign firmware

Signing adds the MCUboot header, the image hash and the signature to a binary file. Run it as a
post-build step, on the `.bin` output of the build.

```bash
mcusign sign --key signing-key.pem --align 4 --version 1.2.3+4 --header-size 0x400     --pad-header --slot-size 0x40000 firmware.bin firmware-signed.bin
```

The values have to match the target:

- `--version` is `major.minor.revision+build`; the later parts are optional.
- `--header-size` is the size of the header area the bootloader and the firmware expect.
- `--pad-header` adds that area in front of the binary. Leave it out if the build already reserves
  it, as zeros, at the start of the file.
- `--align` is the write size of the flash.
- `--slot-size` is the usable size of the slot. Signing fails if the image and the MCUboot trailer
  don't fit, instead of the update failing later on the device.

Without `--key` the image gets a header and a hash but no signature, which a bootloader that
requires signatures rejects.

### Sign with a protected key in a build pipeline

When the key has a passphrase, set `MCUSIGN_PASSPHRASE` from the secret store of your build system
so that signing never stops to ask. Without the variable, `mcusign` prompts when run in a terminal
and fails otherwise.

```bash
MCUSIGN_PASSPHRASE="$SIGNING_PASSPHRASE" mcusign sign --key signing-key.pem --version 1.2.3     --header-size 0x400 --pad-header --slot-size 0x40000 firmware.bin firmware-signed.bin
```

### Sign with a key in Azure Key Vault or Managed HSM

The private key never leaves the vault: `mcusign` writes the digest, the Azure CLI signs it and
`mcusign` puts the signature in the image. The key must be an `EC` or `EC-HSM` key on curve P-256,
or an `RSA` or `RSA-HSM` key of 2048 or 3072 bits, and the signed-in identity needs permission to
sign with it.

Download the public key once, and embed it in the bootloader with `getpub`:

```bash
az keyvault key download --vault-name my-vault --name firmware-signing --encoding PEM --file public.pem
mcusign getpub -k public.pem --lang c -o signing_pub_key.c
```

Then sign each build in three steps:

```bash
# 1. Write the SHA-256 digest of the image
mcusign sign --align 4 --version 1.2.3 --header-size 0x400 --pad-header --slot-size 0x40000 \
    --vector-to-sign digest firmware.bin firmware.digest

# 2. Sign the digest with the key in the vault (use PS256 instead of ES256 for an RSA key)
az keyvault key sign --vault-name my-vault --name firmware-signing --algorithm ES256 \
    --digest "$(base64 -w0 firmware.digest)" --query signature -o tsv > firmware.sig

# 3. Create the signed image
mcusign sign --align 4 --version 1.2.3 --header-size 0x400 --pad-header --slot-size 0x40000 \
    --fix-sig firmware.sig --fix-sig-pubkey public.pem firmware.bin firmware-signed.bin
```

In PowerShell, the digest argument is
`([Convert]::ToBase64String([IO.File]::ReadAllBytes("$PWD/firmware.digest")))`.

For Managed HSM, use `--hsm-name my-hsm` instead of `--vault-name my-vault`.

- Steps 1 and 3 need the same input file and options.
- Step 3 checks the signature against the public key and writes nothing if it doesn't verify.
- The slot size is checked in step 3 only.
- Add `--version` with the key version to the `az` commands, so that rotating the key in the vault
  can't silently stop matching the public key in the bootloader.

Other signers work the same way. `--fix-sig` takes a file with the base64 of a signature of the
digest:

- ECDSA: DER, or the 64 byte r||s form.
- RSA: PSS with SHA-256, MGF1 with SHA-256 and a 32 byte salt, 256 or 384 bytes. PKCS#1 v1.5
  signatures (`RS256`) are rejected.

`--sig-out` saves the signature of an image as base64, DER for ECDSA.

### Verify an image before release

Check that an image is intact and was signed with the expected key. The public or the private key
works. On success the image version and digest are printed.

```bash
mcusign verify --key signing-key.pem firmware-signed.bin
```

Without `--key` only the hash is checked, which says nothing about who signed the image.

### Identify an image

Print the image digest, for example to record it with a release or to match a file against what a
device reports. The digest is checked against the one stored in the image first.

```bash
mcusign hash firmware-signed.bin
```

### Use in scripts

Exit codes are 0 for success, 1 when signing or verification fails and 2 for a usage error, such as
a bad version number or an unsupported option.

`mcusign version` prints the tool version, including the abbreviated Git commit ID as build metadata.

## Differences from imgtool

- Only ECDSA P-256, RSA-2048 and RSA-3072 keys. P-384, Ed25519, encryption, dependencies,
  compression, trailer padding (`--pad`, `--confirm`), security counter, custom TLVs and Intel HEX files are rejected.
- `--fix-sig` also accepts base64url, and the r||s form of an ECDSA signature. The signature is
  verified before the image is written; imgtool writes it unchecked.
- `hash` is new: it prints the image digest after checking it against the SHA256 TLV.
- The passphrase of an encrypted key is read from `MCUSIGN_PASSPHRASE` when set, otherwise
  prompted for on a terminal.
- `keygen` does not overwrite an existing file unless `--force` is given.
- `getpub` only emits C source.
- Legacy OpenSSL encrypted PEM files (`Proc-Type`) are not supported; use encrypted PKCS#8.

## Contributing

Building, testing and releasing are covered in the
[development guide](https://github.com/josesimoes/McuImageSigner/blob/main/README.development.md).

## License

MIT. See [NOTICE](https://github.com/josesimoes/McuImageSigner/blob/main/NOTICE) for the credit to imgtool.
