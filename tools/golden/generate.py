#!/usr/bin/env python3
"""Regenerate the golden vectors with imgtool, the reference implementation.

    pip install -r tools/golden/requirements.txt
    python tools/golden/generate.py

Inputs are deterministic and the test keys are reused when present. ECDSA
signatures are randomised, so signed outputs differ in the signature on every run.
The keys written here exist only for tests. Never use them to sign firmware.
"""

import base64
import hashlib
import json
import subprocess
import sys
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from imgtool import imgtool_version

FIXTURES = Path(__file__).resolve().parents[2] / "McuImageSigner.Tests" / "Fixtures"
PASSPHRASE = "golden-test-passphrase"


def imgtool(*args, check=True):
    result = subprocess.run(
        [sys.executable, "-m", "imgtool.main", *map(str, args)],
        capture_output=True, text=True, cwd=FIXTURES)
    if check and result.returncode != 0:
        raise SystemExit(f"imgtool {' '.join(map(str, args))}\n{result.stdout}{result.stderr}")
    return result


def payload(length):
    out = bytearray()
    counter = 0
    while len(out) < length:
        out += hashlib.sha256(counter.to_bytes(4, "little")).digest()
        counter += 1
    return bytes(out[:length])


def write_text(name, text):
    (FIXTURES / name).write_bytes(text.replace("\r\n", "\n").encode("utf-8"))


def create_keys():
    # imgtool prompts for the passphrase, so the encrypted copy is made with
    # the same library call imgtool uses.
    from cryptography.hazmat.primitives import serialization
    from imgtool import keys

    if not (FIXTURES / "test-key.pem").exists():
        imgtool("keygen", "-k", "test-key.pem", "-t", "ecdsa-p256")
    if not (FIXTURES / "other-key.pem").exists():
        imgtool("keygen", "-k", "other-key.pem", "-t", "ecdsa-p256")
    if not (FIXTURES / "p384-key.pem").exists():
        imgtool("keygen", "-k", "p384-key.pem", "-t", "ecdsa-p384")
    if not (FIXTURES / "rsa-key.pem").exists():
        imgtool("keygen", "-k", "rsa-key.pem", "-t", "rsa-2048")
    if not (FIXTURES / "ed25519-key.pem").exists():
        imgtool("keygen", "-k", "ed25519-key.pem", "-t", "ed25519")

    key = keys.load(str(FIXTURES / "test-key.pem"))
    if not (FIXTURES / "test-key-encrypted.pem").exists():
        key.export_private(str(FIXTURES / "test-key-encrypted.pem"), passwd=PASSPHRASE.encode())

    sec1 = key.key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption())
    (FIXTURES / "test-key-sec1.pem").write_bytes(sec1)
    (FIXTURES / "test-key-public.pem").write_bytes(key.get_public_pem())

    imgtool("getpub", "-k", "test-key.pem", "--lang", "c", "-o", "getpub.c")
    write_text("getpub.c", (FIXTURES / "getpub.c").read_text())


def external_signing(name, args, infile, outfile):
    """Vectors for external signing, from the signature imgtool just wrote."""
    key_at = args.index("--key")
    args = args[:key_at] + args[key_at + 2:]

    for vector in ("digest", "payload"):
        imgtool(*args, "--vector-to-sign", vector, infile, f"{name}.{vector}.bin")

    # The same signature as Azure Key Vault would return it.
    der = base64.b64decode((FIXTURES / f"{name}.sig").read_bytes())
    r, s = decode_dss_signature(der)
    raw = r.to_bytes(32, "big") + s.to_bytes(32, "big")
    (FIXTURES / f"{name}.rawsig").write_bytes(base64.b64encode(raw))

    imgtool(*args, "--fix-sig", f"{name}.sig", "--fix-sig-pubkey", "test-key-public.pem",
            infile, "fixed.out.bin")
    if (FIXTURES / "fixed.out.bin").read_bytes() != (FIXTURES / outfile).read_bytes():
        raise SystemExit(f"{name}: imgtool --fix-sig did not reproduce the image")
    (FIXTURES / "fixed.out.bin").unlink()


def main():
    if imgtool_version != "2.1.0":
        raise SystemExit(f"imgtool 2.1.0 is required, found {imgtool_version}")

    FIXTURES.mkdir(parents=True, exist_ok=True)
    create_keys()

    cases = []

    def case(name, header, align, version, slot, body=1021, pad_header=True,
             key=True, max_align=None, expect_error=False):
        infile = f"{name}.in.bin"
        outfile = f"{name}.signed.bin"
        data = payload(body)
        if not pad_header:
            data = bytes(header) + data
        (FIXTURES / infile).write_bytes(data)

        args = ["sign", "--align", align, "--version", version,
                "--header-size", header, "--slot-size", slot]
        if pad_header:
            args.append("--pad-header")
        if max_align is not None:
            args += ["--max-align", max_align]
        if key:
            args += ["--key", "test-key.pem"]
        (FIXTURES / outfile).unlink(missing_ok=True)
        signature_args = ["--sig-out", f"{name}.sig"] if key else []
        result = imgtool(*args, *signature_args, infile, outfile, check=not expect_error)
        if expect_error and result.returncode == 0:
            raise SystemExit(f"{name}: imgtool was expected to fail")
        if key:
            external_signing(name, args, infile, outfile)

        cases.append({
            "name": name, "input": infile,
            "expected": None if expect_error else outfile,
            "headerSize": header, "align": align, "maxAlign": max_align,
            "version": version, "slotSize": slot, "padHeader": pad_header,
            "signed": key,
        })

    for header in (0x20, 0x200, 0x400):
        for align in (4, 32):
            case(f"h{header:x}-a{align}", header, align, "1.2.3+4", 0x20000)

    case("no-pad-header", 0x200, 4, "1.2.3+4", 0x20000, pad_header=False)
    case("unsigned", 0x200, 4, "1.2.3+4", 0x20000, key=False)
    case("version-major-only", 0x20, 4, "7", 0x20000)
    case("version-no-build", 0x20, 4, "1.2.3", 0x20000)
    case("version-maximum", 0x20, 4, "255.255.65535+4294967295", 0x20000)
    case("align1", 0x20, 1, "1.0.0", 0x20000)
    case("align8", 0x20, 8, "1.0.0", 0x20000)
    case("max-align16", 0x20, 8, "1.0.0", 0x20000, max_align=16)

    # Slot limit. Unsigned images have a fixed length, so the boundary is exact.
    # A DER signature varies between 70 and 72 bytes, which would not be.
    for align, max_align in ((4, 8), (32, 32)):
        trailer = 128 * 3 * align + max_align * 4 + max(max_align, 16)
        exact = 0x200 + 1021 + 4 + 36 + trailer
        for label, slot, fails in (("exact", exact, False),
                                   ("plus1", exact + 1, False),
                                   ("minus1", exact - 1, True)):
            case(f"slot-a{align}-{label}", 0x200, align, "1.0.0", slot,
                 key=False, expect_error=fails)

    versions = {}
    for text in ["0", "1", "1.2", "1.2.3", "1.2.3+4", "0.0.0+0", "255.255.65535+4294967295",
                 "", "1.2.0.0", "1.2+3", "01.2.3", "1.2.3+", "1.2.3-rc1", "v1.2.3",
                 "-1", "256.0.0", "0.256.0", "0.0.65536", "0.0.0+4294967296"]:
        (FIXTURES / "version.in.bin").write_bytes(payload(16))
        result = imgtool("sign", "--version=" + text, "--header-size", 32, "--pad-header",
                         "--slot-size", 0x20000, "version.in.bin", "version.out.bin",
                         check=False)
        versions[text] = result.returncode == 0
    (FIXTURES / "version.in.bin").unlink()
    (FIXTURES / "version.out.bin").unlink(missing_ok=True)

    manifest = {"imgtool": imgtool_version, "passphrase": PASSPHRASE,
                "cases": cases, "versions": versions}
    write_text("manifest.json", json.dumps(manifest, indent=2) + "\n")
    print(f"{len(cases)} cases written to {FIXTURES}")


if __name__ == "__main__":
    main()
