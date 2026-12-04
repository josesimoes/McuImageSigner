#!/usr/bin/env python3
"""Check mcusign and imgtool against each other.

    python tools/golden/crosscheck.py <command that runs mcusign>

Each tool signs with the CMake arguments of nf-interpreter and the other one
verifies. Also compares the getpub output and the external signing flow, with a
local key standing in for Azure Key Vault.
"""

import base64
import os
import subprocess
import sys
import tempfile
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils

IMGTOOL = [sys.executable, "-m", "imgtool.main"]


def run(command, *args):
    result = subprocess.run([*command, *map(str, args)], capture_output=True, text=True)
    if result.returncode != 0:
        raise SystemExit(f"FAILED: {' '.join([*command, *map(str, args)])}\n{result.stdout}{result.stderr}")
    return result.stdout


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

    der = key.sign(vectors["digest"], ec.ECDSA(utils.Prehashed(hashes.SHA256())))
    r, s = utils.decode_dss_signature(der)
    (folder / "der.sig").write_bytes(base64.b64encode(der))
    (folder / "raw.sig").write_bytes(base64.b64encode(r.to_bytes(32, "big") + s.to_bytes(32, "big")))

    for tool, signature, name in ((mcusign, "raw.sig", "mcusign.raw"), (mcusign, "der.sig", "mcusign.der"),
                                  (IMGTOOL, "der.sig", "imgtool.der")):
        run(tool, "sign", *args[:-1], "--fix-sig", folder / signature, "--fix-sig-pubkey", public,
            image, folder / f"{name}.bin")

    expected = (folder / "imgtool.der.bin").read_bytes()
    for name in ("mcusign.raw", "mcusign.der"):
        assert (folder / f"{name}.bin").read_bytes() == expected, f"{name} image differs"
    run(IMGTOOL, "verify", "--key", public, folder / "mcusign.raw.bin")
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
        run(IMGTOOL, "keygen", "-k", folder / "imgtool.pem", "-t", "ecdsa-p256")
        run(mcusign, "keygen", "-k", folder / "mcusign.pem", "-t", "ecdsa-p256")

        for key in (folder / "imgtool.pem", folder / "mcusign.pem"):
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
