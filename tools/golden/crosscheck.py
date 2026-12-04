#!/usr/bin/env python3
"""Check mcusign and imgtool against each other.

    python tools/golden/crosscheck.py <command that runs mcusign>

For each key type, each tool signs with the CMake arguments of nf-interpreter and
the other one verifies. Also compares the getpub output and the external signing flow, with a
local key standing in for Azure Key Vault.
"""

import base64
import os
import subprocess
import sys
import tempfile
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa, utils

IMGTOOL = [sys.executable, "-m", "imgtool.main"]
KEY_TYPES = ("ecdsa-p256", "rsa-2048", "rsa-3072")


def run(command, *args):
    result = subprocess.run([*command, *map(str, args)], capture_output=True, text=True)
    if result.returncode != 0:
        raise SystemExit(f"FAILED: {' '.join([*command, *map(str, args)])}\n{result.stdout}{result.stderr}")
    return result.stdout


def vault_signatures(key, digest):
    """Sign a digest as Azure Key Vault would (ES256 or PS256). Returns the base64 text
    for imgtool and the texts mcusign also has to accept."""
    prehashed = utils.Prehashed(hashes.SHA256())
    if isinstance(key, rsa.RSAPrivateKey):
        signature = key.sign(digest, padding.PSS(padding.MGF1(hashes.SHA256()), 32), prehashed)
        return base64.b64encode(signature), [base64.urlsafe_b64encode(signature).rstrip(b"=")]
    der = key.sign(digest, ec.ECDSA(prehashed))
    r, s = utils.decode_dss_signature(der)
    return base64.b64encode(der), [base64.b64encode(r.to_bytes(32, "big") + s.to_bytes(32, "big"))]


def external_signing(mcusign, key_path, image, folder):
    key = serialization.load_pem_private_key(key_path.read_bytes(), None)
    public = folder / "public.pem"
    public.write_bytes(key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
    args = ["--align", 4, "--version", "1.2.3+4", "--header-size", 0x200, "--pad-header",
            "--slot-size", 0x40000, image]

    vectors = {}
    for vector in ("digest", "payload"):
        run(mcusign, "sign", *args[:-1], "--vector-to-sign", vector, image, folder / f"mcusign.{vector}")
        run(IMGTOOL, "sign", *args[:-1], "--vector-to-sign", vector, image, folder / f"imgtool.{vector}")
        vectors[vector] = (folder / f"mcusign.{vector}").read_bytes()
        assert vectors[vector] == (folder / f"imgtool.{vector}").read_bytes(), f"{vector} differs"

    der, others = vault_signatures(key, vectors["digest"])
    (folder / "imgtool.sig").write_bytes(der)
    signers = [(IMGTOOL, "imgtool.sig", "imgtool"), (mcusign, "imgtool.sig", "mcusign.same")]
    for index, other in enumerate(others):
        (folder / f"other{index}.sig").write_bytes(other)
        signers.append((mcusign, f"other{index}.sig", f"mcusign.other{index}"))

    for tool, signature, name in signers:
        run(tool, "sign", *args[:-1], "--fix-sig", folder / signature, "--fix-sig-pubkey", public,
            image, folder / f"{name}.bin")

    expected = (folder / "imgtool.bin").read_bytes()
    for _, _, name in signers[1:]:
        assert (folder / f"{name}.bin").read_bytes() == expected, f"{name} image differs"
        run(IMGTOOL, "verify", "--key", public, folder / f"{name}.bin")
    print(f"OK  {key_path.stem} key, external signing")


def main():
    if len(sys.argv) < 2:
        raise SystemExit(__doc__)
    mcusign = sys.argv[1:]

    with tempfile.TemporaryDirectory() as folder:
        folder = Path(folder)
        image = folder / "image.bin"
        image.write_bytes(os.urandom(100_000))

        # Keys from both generators, plain; passphrase handling is covered by the unit tests.
        keys = []
        for key_type in KEY_TYPES:
            for tool, name in ((IMGTOOL, "imgtool"), (mcusign, "mcusign")):
                keys.append(folder / f"{name}-{key_type}.pem")
                run(tool, "keygen", "-k", keys[-1], "-t", key_type)

        for key in keys:
            assert run(mcusign, "getpub", "-k", key) == run(IMGTOOL, "getpub", "-k", key), "getpub differs"

            for header, align in ((0x20, 32), (0x200, 4), (0x400, 4)):
                args = ["--key", key, "--align", align, "--version", "1.2.3+4",
                        "--header-size", header, "--pad-header", "--slot-size", 0x40000, image]

                for signer, verifier, name in ((mcusign, IMGTOOL, "mcusign"), (IMGTOOL, mcusign, "imgtool")):
                    signed = folder / f"{name}.signed.bin"
                    run(signer, "sign", *args, signed)
                    run(verifier, "verify", "--key", key, signed)

                print(f"OK  {key.stem} key, header 0x{header:x}, align {align}")

            external_signing(mcusign, key, image, folder)


if __name__ == "__main__":
    main()
