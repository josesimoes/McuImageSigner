// Several cases are ported from MCUboot's imgtool tests (scripts/tests/test_commands.py
// and test_keys.py).
//
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

using McuImageSigner.Tool;

namespace McuImageSigner.Tests;

[TestClass]
public sealed class CliTests : IDisposable
{
    private readonly string _directory = Directory.CreateTempSubdirectory("mcusign-").FullName;
    private readonly Dictionary<string, string> _variables = [];
    private readonly Queue<string> _answers = new();
    private bool _interactive;

    public void Dispose() => Directory.Delete(_directory, true);

    [TestMethod]
    [DataRow("sign")]
    [DataRow("create")]
    public void SignsAndVerifies(string command)
    {
        // The arguments of nf_sign_nanoclr_image in nf-interpreter.
        string signed = Temp("signed.bin");
        Result sign = Run(
            command, "--key", Fixture("test-key.pem"), "--align", "4", "--version", "1.2.3+4",
            "--header-size", "0x400", "--pad-header", "--slot-size", "0x20000", Input(), signed);
        Assert.AreEqual(Cli.Success, sign.Code, sign.Error);

        foreach (string key in new[] { "test-key.pem", "test-key-public.pem" })
        {
            Result verify = Run("verify", "-k", Fixture(key), signed);
            Assert.AreEqual(Cli.Success, verify.Code, verify.Error);
            Assert.Contains("Image was correctly validated", verify.Out);
            Assert.Contains("Image version: 1.2.3+4", verify.Out);
        }

        Result wrongKey = Run("verify", "-k", Fixture("other-key.pem"), signed);
        Assert.AreEqual(Cli.Failure, wrongKey.Code);
        Assert.Contains("No signature found", wrongKey.Error);
    }

    [TestMethod]
    public void HashPrintsTheImageDigest()
    {
        Result hash = Run("hash", Fixture("h200-a4.signed.bin"));
        Result verify = Run("verify", Fixture("h200-a4.signed.bin"));

        Assert.AreEqual(Cli.Success, hash.Code, hash.Error);
        Assert.AreEqual(64, hash.Out.Trim().Length);
        Assert.Contains($"Image digest: {hash.Out.Trim()}", verify.Out);
        Assert.AreEqual(Cli.Success, Run("hash", Fixture("unsigned.signed.bin")).Code);
        Assert.AreEqual(Cli.Failure, Run("hash", Input()).Code);
    }

    [TestMethod]
    public void PublicKeyCannotSign()
    {
        Result result = Sign("-k", Fixture("test-key-public.pem"));

        Assert.AreEqual(Cli.Failure, result.Code);
        Assert.Contains("requires a private key", result.Error);
        Assert.IsFalse(File.Exists(Temp("out.bin")));
    }

    [TestMethod]
    [DataRow("rsa4096-key.pem")]
    [DataRow("ed25519-key.pem")]
    [DataRow("p384-key.pem")]
    public void OtherKeyTypesAreRejected(string key)
    {
        Result result = Sign("-k", Fixture(key));

        Assert.AreEqual(Cli.Failure, result.Code);
        Assert.Contains("Only ECDSA P-256, RSA-2048 and RSA-3072 are supported", result.Error);
    }

    [TestMethod]
    [DataRow("1.2.0.0")]
    [DataRow("1.2+3")]
    [DataRow("abc")]
    public void BadVersionsAreUsageErrors(string version)
    {
        Result result = Run("sign", "-v", version, "-H", "32", "-S", "0x1000", "--pad-header", Input(), Temp("out.bin"));

        Assert.AreEqual(Cli.UsageError, result.Code);
        Assert.Contains("Invalid version number", result.Error);
    }

    [TestMethod]
    [DataRow("--encrypt=key.pem")]
    [DataRow("-E")]
    [DataRow("--dependencies")]
    [DataRow("--compression")]
    [DataRow("--pad")]
    [DataRow("--confirm")]
    public void UnsupportedOptionsAreNamed(string option)
    {
        Result result = Sign(option);

        Assert.AreEqual(Cli.UsageError, result.Code);
        Assert.Contains("is not supported by mcusign", result.Error);
    }

    [TestMethod]
    [DataRow("-H", "31")]
    [DataRow("-H", "0x")]
    [DataRow("-S", "-1")]
    [DataRow("--align", "3")]
    public void BadNumbersAreUsageErrors(string option, string value)
    {
        List<string> args = ["sign", "-v", "1.0", "--pad-header", Input(), Temp("out.bin")];
        args.AddRange([option, value]);

        if (option != "-H")
        {
            args.AddRange(["-H", "32"]);
        }

        if (option != "-S")
        {
            args.AddRange(["-S", "0x1000"]);
        }

        Assert.AreEqual(Cli.UsageError, Run([.. args]).Code);
    }

    [TestMethod]
    public void SlotOverflowFails()
    {
        Result result = Run("sign", "-v", "1.0", "-H", "32", "-S", "0x100", "--pad-header", Input(), Temp("out.bin"));

        Assert.AreEqual(Cli.Failure, result.Code);
        Assert.Contains("exceeds requested size", result.Error);
    }

    [TestMethod]
    public void HexFilesAreRejected()
    {
        Result result = Run("sign", "-v", "1.0", "-H", "32", "-S", "0x1000", "--pad-header", Input(), Temp("out.hex"));

        Assert.AreEqual(Cli.Failure, result.Code);
        Assert.Contains("Intel HEX", result.Error);
    }

    [TestMethod]
    public void EncryptedKeyUsesVariableOrPrompt()
    {
        string key = Fixture("test-key-encrypted.pem");

        Result missing = Sign("-k", key);
        Assert.AreEqual(Cli.Failure, missing.Code);
        Assert.Contains(CliEnvironment.PassphraseVariable, missing.Error);

        _interactive = true;
        _answers.Enqueue(Fixtures.Manifest.Passphrase);
        Assert.AreEqual(Cli.Success, Sign("-k", key).Code);

        _interactive = false;
        _variables[CliEnvironment.PassphraseVariable] = Fixtures.Manifest.Passphrase;
        Assert.AreEqual(Cli.Success, Sign("-k", key).Code);
    }

    [TestMethod]
    public void GetPubWritesTheSameSourceAsImgtool()
    {
        string expected = File.ReadAllText(Fixture("getpub.c")).ReplaceLineEndings();
        string file = Temp("pub.c");

        Result console = Run("getpub", "-k", Fixture("test-key.pem"), "--lang", "c");
        Result written = Run("getpub", "-k", Fixture("test-key-public.pem"), "-e", "lang-c", "-o", file);

        Assert.AreEqual(Cli.Success, console.Code, console.Error);
        Assert.AreEqual(Cli.Success, written.Code, written.Error);
        Assert.AreEqual(expected, console.Out);
        Assert.AreEqual(expected, File.ReadAllText(file));
        Assert.AreEqual(Cli.UsageError, Run("getpub", "-k", file, "--lang", "rust").Code);
    }

    [TestMethod]
    public void KeyGenCreatesAndProtectsKeys()
    {
        string key = Temp("key.pem");

        Assert.AreEqual(Cli.Success, Run("keygen", "-k", key, "-t", "ecdsa-p256").Code);
        string first = File.ReadAllText(key);
        Assert.StartsWith("-----BEGIN PRIVATE KEY-----", first);

        Assert.AreEqual(Cli.Failure, Run("keygen", "-k", key, "-t", "ecdsa-p256").Code);
        Assert.AreEqual(first, File.ReadAllText(key));

        _interactive = true;
        _answers.Enqueue("secret");
        _answers.Enqueue("secret");
        Assert.AreEqual(Cli.Success, Run("keygen", "-k", key, "-t", "ecdsa-p256", "-p", "--force").Code);
        Assert.StartsWith("-----BEGIN ENCRYPTED PRIVATE KEY-----", File.ReadAllText(key));

        _answers.Enqueue("one");
        _answers.Enqueue("two");
        Assert.AreEqual(Cli.Failure, Run("keygen", "-k", Temp("other.pem"), "-t", "ecdsa-p256", "-p").Code);
        Assert.IsFalse(File.Exists(Temp("other.pem")));

        Assert.AreEqual(Cli.UsageError, Run("keygen", "-k", Temp("rsa.pem"), "-t", "rsa-4096").Code);
    }

    [TestMethod]
    [DataRow("rsa-2048", "rsa_pub_key_len = 270;")]
    [DataRow("rsa-3072", "rsa_pub_key_len = 398;")]
    public void RsaKeysFromKeyGenSignAndVerify(string type, string length)
    {
        string key = Temp("key.pem");
        Result keygen = Run("keygen", "-k", key, "-t", type);
        Assert.AreEqual(Cli.Success, keygen.Code, keygen.Error);

        Result source = Run("getpub", "-k", key);
        Assert.Contains(length, source.Out);

        Result sign = Sign("-k", key);
        Assert.AreEqual(Cli.Success, sign.Code, sign.Error);

        Result verify = Run("verify", "-k", key, Temp("out.bin"));
        Assert.AreEqual(Cli.Success, verify.Code, verify.Error);

        foreach (string other in new[] { "test-key.pem", "rsa-other-key.pem" })
        {
            Result wrongKey = Run("verify", "-k", Fixture(other), Temp("out.bin"));
            Assert.AreEqual(Cli.Failure, wrongKey.Code);
            Assert.Contains("No signature found", wrongKey.Error);
        }
    }

    [TestMethod]
    [DataRow("rsa2048-h200-a4")]
    [DataRow("rsa3072-h200-a4")]
    public void SignsWithAnExternalRsaSignature(string name)
    {
        GoldenCase golden = Fixtures.Manifest.Cases.Single(c => c.Name == name);

        Result result = External(
            name, "--fix-sig", Fixture($"{name}.sig"), "--fix-sig-pubkey", Fixture(golden.PublicKey!),
            "--sig-out", Temp("out.sig"), Temp("out.bin"));

        Assert.AreEqual(Cli.Success, result.Code, result.Error);
        CollectionAssert.AreEqual(Fixtures.Bytes(golden.Expected!), File.ReadAllBytes(Temp("out.bin")));
        Assert.AreEqual(File.ReadAllText(Fixture($"{name}.sig")), File.ReadAllText(Temp("out.sig")));
    }

    [TestMethod]
    [DataRow("h200-a4.rawsig", false)]
    [DataRow("h200-a4.rawsig", true)]
    [DataRow("h200-a4.sig", false)]
    public void SignsWithAnExternalSignature(string file, bool urlSafe)
    {
        string signature = File.ReadAllText(Fixture(file));

        if (urlSafe)
        {
            signature = signature.TrimEnd('=').Replace('+', '-').Replace('/', '_');
        }

        File.WriteAllText(Temp("in.sig"), signature + Environment.NewLine);

        Result result = External(
            "h200-a4", "--fix-sig", Temp("in.sig"), "--fix-sig-pubkey", Fixture("test-key-public.pem"),
            "--sig-out", Temp("out.sig"), Temp("out.bin"));

        Assert.AreEqual(Cli.Success, result.Code, result.Error);
        CollectionAssert.AreEqual(Fixtures.Bytes("h200-a4.signed.bin"), File.ReadAllBytes(Temp("out.bin")));
        Assert.AreEqual(File.ReadAllText(Fixture("h200-a4.sig")), File.ReadAllText(Temp("out.sig")));
    }

    [TestMethod]
    [DataRow("digest")]
    [DataRow("payload")]
    public void WritesTheVectorToSign(string vector)
    {
        Result result = External("h200-a4", "--vector-to-sign", vector, Temp("out.bin"));

        Assert.AreEqual(Cli.Success, result.Code, result.Error);
        CollectionAssert.AreEqual(Fixtures.Bytes($"h200-a4.{vector}.bin"), File.ReadAllBytes(Temp("out.bin")));
    }

    [TestMethod]
    public void SignatureOfAPrivateKeyCanBeSaved()
    {
        Result result = Sign("-k", Fixture("test-key.pem"), "--sig-out", Temp("out.sig"));

        Assert.AreEqual(Cli.Success, result.Code, result.Error);
        byte[] signature = Convert.FromBase64String(File.ReadAllText(Temp("out.sig")));
        CollectionAssert.AreEqual(signature, File.ReadAllBytes(Temp("out.bin"))[^signature.Length..]);
    }

    [TestMethod]
    [DataRow("input")]
    [DataRow("output")]
    [DataRow("key")]
    public void SignatureOutputCannotOverwriteSigningInputs(string target)
    {
        string input = Input();
        string output = Temp("out.bin");
        string key = Fixture("test-key.pem");
        string signatureOutput = target switch
        {
            "input" => input,
            "output" => Path.Combine(_directory, ".", "out.bin"),
            "key" => key,
            _ => throw new ArgumentOutOfRangeException(nameof(target)),
        };
        byte[] original = File.ReadAllBytes(target == "key" ? key : input);

        Result result = Run(
            "sign", "-v", "1.0", "-H", "32", "-S", "0x1000", "--pad-header", "--key", key,
            "--sig-out", signatureOutput, input, output);

        Assert.AreEqual(Cli.Failure, result.Code);
        Assert.Contains("must not overwrite", result.Error);
        Assert.IsFalse(File.Exists(output));
        CollectionAssert.AreEqual(original, File.ReadAllBytes(target == "key" ? key : input));
    }

    [TestMethod]
    [DataRow("signature")]
    [DataRow("public key")]
    public void ExternalSignatureOutputCannotOverwriteInputs(string target)
    {
        string signature = Temp("in.sig");
        File.WriteAllText(signature, File.ReadAllText(Fixture("h200-a4.rawsig")));
        string publicKey = Fixture("test-key-public.pem");
        string signatureOutput = target switch
        {
            "signature" => signature,
            "public key" => publicKey,
            _ => throw new ArgumentOutOfRangeException(nameof(target)),
        };
        byte[] original = File.ReadAllBytes(signatureOutput);

        Result result = External(
            "h200-a4", "--fix-sig", signature, "--fix-sig-pubkey", publicKey,
            "--sig-out", signatureOutput, Temp("out.bin"));

        Assert.AreEqual(Cli.Failure, result.Code);
        Assert.Contains("must not overwrite", result.Error);
        Assert.IsFalse(File.Exists(Temp("out.bin")));
        CollectionAssert.AreEqual(original, File.ReadAllBytes(signatureOutput));
    }

    [TestMethod]
    [DataRow("other-key.pem", null, "does not verify")]
    [DataRow("test-key-public.pem", "not base64!", "base64 signature")]
    [DataRow("test-key-public.pem", "", "Not an ECDSA P-256 signature")]
    [DataRow("p384-key.pem", null, "Only ECDSA P-256")]
    [DataRow("rsa-key-public.pem", null, "Not an RSA-2048 signature")]
    public void BadExternalSignaturesWriteNothing(string key, string? signature, string expected)
    {
        File.WriteAllText(Temp("in.sig"), signature ?? File.ReadAllText(Fixture("h200-a4.rawsig")));

        Result result = External(
            "h200-a4", "--fix-sig", Temp("in.sig"), "--fix-sig-pubkey", Fixture(key),
            "--sig-out", Temp("out.sig"), Temp("out.bin"));

        Assert.AreEqual(Cli.Failure, result.Code);
        Assert.Contains(expected, result.Error);
        Assert.IsFalse(File.Exists(Temp("out.bin")));
        Assert.IsFalse(File.Exists(Temp("out.sig")));
    }

    [TestMethod]
    [DataRow("--fix-sig x")]
    [DataRow("--fix-sig-pubkey x")]
    [DataRow("--fix-sig x --fix-sig-pubkey x --key x")]
    [DataRow("--sig-out x")]
    [DataRow("--vector-to-sign digest --sig-out x --key x")]
    [DataRow("--vector-to-sign digest --fix-sig x --fix-sig-pubkey x")]
    [DataRow("--vector-to-sign hash")]
    public void ConflictingSignatureOptionsAreUsageErrors(string options)
    {
        Result result = Sign(options.Split(' '));

        Assert.AreEqual(Cli.UsageError, result.Code, result.Error);
        Assert.IsFalse(File.Exists(Temp("out.bin")));
    }

    [TestMethod]
    public void HelpAndVersion()
    {
        Result help = Run("--help");
        Assert.AreEqual(Cli.Success, help.Code);

        foreach (string command in new[] { "sign", "verify", "hash", "getpub", "keygen", "version" })
        {
            Assert.Contains(command, help.Out);
            Assert.AreEqual(Cli.Success, Run(command, "-h").Code, command);
        }

        Result version = Run("version");
        Assert.AreEqual(Cli.Success, version.Code);
        Assert.AreEqual(ThisAssembly.AssemblyInformationalVersion, version.Out.Trim());
        Assert.MatchesRegex(@"\+[0-9a-f]{10}(\.|$)", version.Out.Trim());
        Assert.AreEqual(Cli.UsageError, Run("unknown").Code);
    }

    private static string Fixture(string name) => Fixtures.PathOf(name);

    private string Temp(string name) => Path.Combine(_directory, name);

    private string Input()
    {
        string path = Temp("in.bin");
        File.WriteAllBytes(path, Enumerable.Range(0, 512).Select(i => (byte)i).ToArray());
        return path;
    }

    // Signs the input of a golden case, with the options it was made with.
    private Result External(string name, params string[] extra)
    {
        GoldenCase golden = Fixtures.Manifest.Cases.Single(c => c.Name == name);
        string[] options =
        [
            "sign", "-v", golden.Version, "-H", $"{golden.HeaderSize}", "-S", $"{golden.SlotSize}",
            "--align", $"{golden.Align}", "--pad-header", Fixture(golden.Input),
        ];

        return Run([.. options, .. extra]);
    }

    private Result Sign(params string[] extra) =>
        Run(["sign", "-v", "1.0", "-H", "32", "-S", "0x1000", "--pad-header", Input(), Temp("out.bin"), .. extra]);

    private Result Run(params string[] args)
    {
        StringWriter output = new();
        StringWriter error = new();
        CliEnvironment environment = new()
        {
            Out = output,
            Error = error,
            GetVariable = name => _variables.GetValueOrDefault(name),
            IsInteractive = _interactive,
            Prompt = _ => _answers.Dequeue(),
        };

        int code = Cli.Run(args, environment);
        return new Result(code, output.ToString(), error.ToString());
    }

    private sealed record Result(int Code, string Out, string Error);
}
