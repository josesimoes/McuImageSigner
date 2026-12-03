# McuImageSigner

`mcusign` signs [MCUboot](https://github.com/mcu-tools/mcuboot) images in .NET, replacing Python
`imgtool` for ECDSA P-256. Output matches imgtool 2.1.0 byte for byte, except for the signature
itself, which is randomised by design.

## Install

Requires the .NET 10 SDK. The package is not on nuget.org, build it from this repository:

```bash
dotnet pack src/McuImageSigner.Tool -c Release -o artifacts
dotnet tool install --global McuImageSigner.Tool --add-source artifacts
```

## Use

```bash
mcusign keygen -k signing-key.pem -t ecdsa-p256
mcusign getpub -k signing-key.pem --lang c -o signing_pub_key.c
mcusign sign --key signing-key.pem --align 4 --version 1.2.3+4 --header-size 0x400 \
    --pad-header --slot-size 0x40000 nanoCLR.bin nanoCLR-signed.bin
mcusign verify --key signing-key.pem nanoCLR-signed.bin
mcusign hash nanoCLR-signed.bin
```

Exit codes: 0 success, 1 failure, 2 usage error.

## Differences from imgtool

- Only ECDSA P-256 keys. RSA, P-384, Ed25519, encryption, dependencies, compression, trailer
  padding (`--pad`, `--confirm`), security counter, custom TLVs, external signatures and Intel HEX
  files are rejected.
- `hash` is new: it prints the image digest after checking it against the SHA256 TLV.
- The passphrase of an encrypted key is read from `MCUSIGN_PASSPHRASE` when set, otherwise
  prompted for on a terminal.
- `keygen` does not overwrite an existing file unless `--force` is given.
- `getpub` only emits C source.
- Legacy OpenSSL encrypted PEM files (`Proc-Type`) are not supported; use encrypted PKCS#8.

## Library

`McuImageSigner` (net10.0, no package dependencies) exposes `ImageSigner`, `ImageVerifier` and
`SigningKey`.

## Development

```bash
dotnet test McuImageSigner.slnx -c Release
```

The tests compare against golden vectors in `tests/McuImageSigner.Tests/Fixtures`. The keys there
are for tests only, never sign firmware with them. To regenerate the vectors, or to check both
tools against each other:

```bash
pip install -r tools/golden/requirements.txt
python tools/golden/generate.py
python tools/golden/crosscheck.py dotnet src/McuImageSigner.Tool/bin/Release/net10.0/mcusign.dll
```

## License

MIT. See [NOTICE](NOTICE) for the credit to imgtool.
