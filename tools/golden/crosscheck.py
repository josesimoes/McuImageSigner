#!/usr/bin/env python3
"""Check mcusign and imgtool against each other.

    python tools/golden/crosscheck.py <command that runs mcusign>

Each tool signs with the CMake arguments of nf-interpreter and the other one
verifies. Also compares the getpub output.
"""

import os
import subprocess
import sys
import tempfile
from pathlib import Path

IMGTOOL = [sys.executable, "-m", "imgtool.main"]


def run(command, *args):
    result = subprocess.run([*command, *map(str, args)], capture_output=True, text=True)
    if result.returncode != 0:
        raise SystemExit(f"FAILED: {' '.join([*command, *map(str, args)])}\n{result.stdout}{result.stderr}")
    return result.stdout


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


if __name__ == "__main__":
    main()
