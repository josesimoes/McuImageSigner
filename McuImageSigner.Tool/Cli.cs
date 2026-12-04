using System.CommandLine;
using System.CommandLine.Parsing;
using System.Globalization;
using System.Reflection;

namespace McuImageSigner.Tool;

/// <summary>The mcusign command line. Option names follow imgtool.</summary>
public static class Cli
{
    public const int Success = 0;
    public const int Failure = 1;
    public const int UsageError = 2;

    // keygen types, named as in imgtool.
    private static readonly Dictionary<string, KeyType> KeyTypes = new()
    {
        ["ecdsa-p256"] = KeyType.EcdsaP256,
        ["rsa-2048"] = KeyType.Rsa2048,
        ["rsa-3072"] = KeyType.Rsa3072,
    };

    // imgtool sign options that mcusign does not implement. They are rejected by name
    // so that a build script moved over from imgtool fails with a clear message.
    private static readonly string[] UnsupportedSignOptions =
    [
        "--encrypt", "-E", "--encrypt-keylen", "--clear", "-c", "--dependencies", "-d", "--compression",
        "--pad", "--confirm", "--max-sectors", "-M", "--overwrite-only", "--security-counter", "-s",
        "--boot-record", "--custom-tlv", "--pad-sig", "--endian", "-e", "--load-addr", "-L",
        "--rom-fixed", "-F", "--save-enctlv", "--erased-val", "-R", "--hex-addr", "-x",
        "--public-key-format",
    ];

    public static int Run(string[] args, CliEnvironment environment)
    {
        if (args.Length > 0 && args[0] is "sign" or "create")
        {
            string? unsupported = args.Skip(1)
                .TakeWhile(a => a != "--")
                .Select(a => a.Split('=')[0])
                .FirstOrDefault(UnsupportedSignOptions.Contains);

            if (unsupported is not null)
            {
                environment.Error.WriteLine($"Error: option '{unsupported}' is not supported by mcusign.");
                return UsageError;
            }
        }

        ParseResult result = BuildRootCommand(environment).Parse(args);
        InvocationConfiguration configuration = new()
        {
            Output = environment.Out,
            Error = environment.Error,
            EnableDefaultExceptionHandler = false,
        };

        if (result.Errors.Count > 0 && result.Action is not System.CommandLine.Help.HelpAction)
        {
            foreach (ParseError error in result.Errors)
            {
                environment.Error.WriteLine($"Error: {error.Message}");
            }

            return UsageError;
        }

        try
        {
            return result.Invoke(configuration);
        }
        catch (Exception ex) when (ex is McuImageException or IOException or UnauthorizedAccessException)
        {
            environment.Error.WriteLine($"Error: {ex.Message}");
            return Failure;
        }
    }

    private static RootCommand BuildRootCommand(CliEnvironment environment) =>
        new("Signs MCUboot images with ECDSA P-256 or RSA, compatible with imgtool.")
        {
            SignCommand(environment),
            VerifyCommand(environment),
            HashCommand(environment),
            GetPubCommand(environment),
            KeyGenCommand(environment),
            VersionCommand(environment),
        };

    private static Command SignCommand(CliEnvironment environment)
    {
        Argument<string> input = new("infile") { Description = "Binary to sign." };
        Argument<string> output = new("outfile") { Description = "Signed image to write." };
        Option<string> key = new("--key", "-k") { Description = "PEM private key. Without it only the hash is added." };
        Option<ImageVersion> version = new("--version", "-v")
        {
            Description = "Image version, maj.min.rev+build.",
            Required = true,
            CustomParser = ParseVersion,
        };
        Option<long> headerSize = IntegerOption("--header-size", "-H", "Size of the header area.", 32, ushort.MaxValue);
        Option<long> slotSize = IntegerOption("--slot-size", "-S", "Usable size of the slot.", 0, uint.MaxValue);
        Option<bool> padHeader = new("--pad-header") { Description = "Add the header area to the image." };
        Option<string> align = new("--align") { Description = "Flash write size.", DefaultValueFactory = _ => "1" };
        align.AcceptOnlyFromAmong("1", "2", "4", "8", "16", "32");
        Option<string> maxAlign = new("--max-align") { Description = "Largest write size of both slots." };
        maxAlign.AcceptOnlyFromAmong("8", "16", "32");

        Option<string> vectorToSign = new("--vector-to-sign")
        {
            Description = "Write to outfile the data to sign externally, digest or payload, instead of an image.",
        };
        vectorToSign.AcceptOnlyFromAmong("digest", "payload");
        Option<string> fixSig = new("--fix-sig")
        {
            Description = "File with an externally made signature, base64: DER or r||s for ECDSA, PSS for RSA.",
        };
        Option<string> fixSigPubkey = new("--fix-sig-pubkey") { Description = "PEM public key of --fix-sig." };
        Option<string> sigOut = new("--sig-out") { Description = "File to write the signature to, base64." };

        Command command = new("sign", "Create a signed image.")
        {
            input, output, key, version, headerSize, slotSize, padHeader, align, maxAlign,
            vectorToSign, fixSig, fixSigPubkey, sigOut,
        };
        command.Aliases.Add("create");

        command.Validators.Add(result =>
        {
            bool hasKey = result.GetResult(key) is not null;
            bool hasVector = result.GetResult(vectorToSign) is not null;
            bool hasSignature = result.GetResult(fixSig) is not null;
            bool hasPublicKey = result.GetResult(fixSigPubkey) is not null;
            bool hasSignatureOutput = result.GetResult(sigOut) is not null;

            if (hasSignature != hasPublicKey)
            {
                result.AddError("Please use '--fix-sig' and '--fix-sig-pubkey' together.");
            }

            if (hasSignature && hasKey)
            {
                result.AddError("Please use only one of '--key/-k' or '--fix-sig'.");
            }

            if (hasVector && (hasSignature || hasSignatureOutput))
            {
                result.AddError("'--vector-to-sign' cannot be used with '--fix-sig' or '--sig-out'.");
            }
            else if (hasSignatureOutput && !hasKey && !hasSignature)
            {
                result.AddError("'--sig-out' needs a signature, from '--key/-k' or '--fix-sig'.");
            }
        });

        command.SetAction(result =>
        {
            string inputPath = result.GetRequiredValue(input);
            string outputPath = result.GetRequiredValue(output);
            RejectHex(inputPath);
            RejectHex(outputPath);

            string? signaturePath = result.GetValue(fixSig);
            string? keyPath = result.GetValue(signaturePath is null ? key : fixSigPubkey);
            string? signatureOutput = result.GetValue(sigOut);

            if (signatureOutput is not null)
            {
                RejectSignatureOutputCollision(signatureOutput, inputPath, outputPath, keyPath, signaturePath);
            }

            string? max = result.GetValue(maxAlign);
            ImageSigningOptions options = new()
            {
                Version = result.GetRequiredValue(version),
                HeaderSize = (int)result.GetValue(headerSize),
                SlotSize = result.GetValue(slotSize),
                PadHeader = result.GetValue(padHeader),
                Align = int.Parse(result.GetValue(align)!, CultureInfo.InvariantCulture),
                MaxAlign = max is null ? null : int.Parse(max, CultureInfo.InvariantCulture),
            };

            // With --fix-sig this is the public key, the validator rules out having both.
            using SigningKey? signingKey = keyPath is null ? null : LoadKey(keyPath, environment);

            PreparedImage prepared = ImageSigner.Prepare(File.ReadAllBytes(inputPath), options);
            string? vector = result.GetValue(vectorToSign);

            if (vector is not null)
            {
                ReadOnlyMemory<byte> data = vector == "digest" ? prepared.Digest : prepared.Payload;
                File.WriteAllBytes(outputPath, data.Span);
                return Success;
            }

            byte[]? signature = signaturePath is not null
                ? signingKey!.NormalizeSignature(ReadSignature(signaturePath))
                : signingKey?.Sign(prepared.Payload.Span);
            byte[] image = signature is null ? prepared.Complete() : prepared.Complete(signingKey!, signature);
            File.WriteAllBytes(outputPath, image);

            if (signatureOutput is not null)
            {
                File.WriteAllText(signatureOutput, Convert.ToBase64String(signature!));
            }

            return Success;
        });

        return command;
    }

    private static Command VerifyCommand(CliEnvironment environment)
    {
        Argument<string> image = new("imgfile") { Description = "Signed image." };
        Option<string> key = new("--key", "-k") { Description = "PEM public or private key." };
        Command command = new("verify", "Check that a signed image can be verified by the given key.") { image, key };

        command.SetAction(result =>
        {
            string path = result.GetRequiredValue(image);
            RejectHex(path);

            string? keyPath = result.GetValue(key);
            using SigningKey? verificationKey = keyPath is null ? null : LoadKey(keyPath, environment);

            ImageVerification verification = ImageVerifier.Verify(File.ReadAllBytes(path), verificationKey);

            if (verification.Result != VerifyResult.Ok)
            {
                environment.Error.WriteLine(Describe(verification.Result));
                return Failure;
            }

            environment.Out.WriteLine("Image was correctly validated");
            environment.Out.WriteLine($"Image version: {verification.Version}");
            environment.Out.WriteLine($"Image digest: {Convert.ToHexStringLower(verification.Digest!)}");
            return Success;
        });

        return command;
    }

    private static Command HashCommand(CliEnvironment environment)
    {
        Argument<string> image = new("imgfile") { Description = "MCUboot image, signed or unsigned." };
        Command command = new("hash", "Print the MCUboot digest of an image, after checking its SHA256 TLV.") { image };

        command.SetAction(result =>
        {
            string path = result.GetRequiredValue(image);
            RejectHex(path);

            ImageVerification verification = ImageVerifier.Verify(File.ReadAllBytes(path), null);

            if (verification.Result != VerifyResult.Ok)
            {
                environment.Error.WriteLine(
                    verification.Result == VerifyResult.InvalidSignature
                        ? "Image has no SHA256 TLV"
                        : Describe(verification.Result));
                return Failure;
            }

            environment.Out.WriteLine(Convert.ToHexStringLower(verification.Digest!));
            return Success;
        });

        return command;
    }

    private static Command GetPubCommand(CliEnvironment environment)
    {
        Option<string> key = new("--key", "-k") { Description = "PEM key.", Required = true };
        Option<string> lang = new("--lang", "-l") { Description = "Output language: c." };
        lang.AcceptOnlyFromAmong("c");
        Option<string> encoding = new("--encoding", "-e") { Description = "Output encoding: lang-c." };
        encoding.AcceptOnlyFromAmong("lang-c");
        Option<string> output = new("--output", "-o") { Description = "File to write, standard output if omitted." };
        Command command = new("getpub", "Dump the public key as C source.") { key, lang, encoding, output };

        command.Validators.Add(result =>
        {
            if (result.GetResult(lang) is not null && result.GetResult(encoding) is not null)
            {
                result.AddError("Please use only one of '--encoding/-e' or '--lang/-l'.");
            }
        });

        command.SetAction(result =>
        {
            using SigningKey signingKey = LoadKey(result.GetRequiredValue(key), environment);
            string source = signingKey.ToCSource().ReplaceLineEndings();
            string? path = result.GetValue(output);

            if (path is null)
            {
                environment.Out.Write(source);
            }
            else
            {
                File.WriteAllText(path, source);
            }

            return Success;
        });

        return command;
    }

    private static Command KeyGenCommand(CliEnvironment environment)
    {
        Option<string> key = new("--key", "-k") { Description = "Private key file to create.", Required = true };
        Option<string> type = new("--type", "-t")
        {
            Description = $"Key type: {string.Join(", ", KeyTypes.Keys)}.",
            Required = true,
        };
        type.AcceptOnlyFromAmong([.. KeyTypes.Keys]);
        Option<bool> password = new("--password", "-p") { Description = "Protect the key with a passphrase." };
        Option<bool> force = new("--force") { Description = "Overwrite an existing file." };
        Command command = new("keygen", "Generate a private key.") { key, type, password, force };

        command.SetAction(result =>
        {
            string path = result.GetRequiredValue(key);
            bool overwrite = result.GetValue(force);

            if (!overwrite && File.Exists(path))
            {
                throw new McuImageException($"'{path}' already exists, use --force to overwrite it.");
            }

            string? passphrase = result.GetValue(password) ? NewPassphrase(environment) : null;

            using SigningKey signingKey = SigningKey.Generate(KeyTypes[result.GetRequiredValue(type)]);
            WritePrivateKey(path, signingKey.ExportPrivateKeyPem(passphrase), overwrite);
            return Success;
        });

        return command;
    }

    private static Command VersionCommand(CliEnvironment environment)
    {
        Command command = new("version", "Print the mcusign version.");

        command.SetAction(_ =>
        {
            string version = typeof(Cli).Assembly
                .GetCustomAttribute<AssemblyInformationalVersionAttribute>()!
                .InformationalVersion;

            environment.Out.WriteLine(version);
            return Success;
        });

        return command;
    }

    // Base64 or base64url, as the Azure CLI and the Azure REST API return signatures.
    private static byte[] ReadSignature(string path)
    {
        string text = string.Concat(File.ReadAllText(path).Where(c => !char.IsWhiteSpace(c)))
            .Replace('-', '+')
            .Replace('_', '/');

        try
        {
            return Convert.FromBase64String(text.PadRight((text.Length + 3) / 4 * 4, '='));
        }
        catch (FormatException ex)
        {
            throw new McuImageException($"'{path}' does not contain a base64 signature.", ex);
        }
    }

    private static SigningKey LoadKey(string path, CliEnvironment environment) =>
        SigningKey.Load(path, () => Passphrase(environment));

    // The variable wins over the prompt, so that a build started from a terminal never stops to ask.
    private static string? Passphrase(CliEnvironment environment)
    {
        string? value = environment.GetVariable(CliEnvironment.PassphraseVariable);

        if (!string.IsNullOrEmpty(value))
        {
            return value;
        }

        return environment.IsInteractive
            ? environment.Prompt("Enter key passphrase: ")
            : throw new McuImageException(
                $"The key is encrypted: set {CliEnvironment.PassphraseVariable} or run interactively.");
    }

    private static string NewPassphrase(CliEnvironment environment)
    {
        string? value = environment.GetVariable(CliEnvironment.PassphraseVariable);

        if (!string.IsNullOrEmpty(value))
        {
            return value;
        }

        if (!environment.IsInteractive)
        {
            throw new McuImageException(
                $"No passphrase: set {CliEnvironment.PassphraseVariable} or run interactively.");
        }

        string first = environment.Prompt("Enter key passphrase: ");

        if (first.Length == 0 || first != environment.Prompt("Reenter passphrase: "))
        {
            throw new McuImageException("The passphrases are empty or do not match.");
        }

        return first;
    }

    private static void WritePrivateKey(string path, string pem, bool overwrite)
    {
        FileStreamOptions options = new()
        {
            Mode = overwrite ? FileMode.Create : FileMode.CreateNew,
            Access = FileAccess.Write,
        };

        if (!OperatingSystem.IsWindows())
        {
            options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        }

        using FileStream stream = new(path, options);

        if (!OperatingSystem.IsWindows())
        {
            File.SetUnixFileMode(stream.SafeFileHandle, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        }

        using StreamWriter writer = new(stream);
        writer.Write(pem);
    }

    private static void RejectHex(string path)
    {
        if (Path.GetExtension(path).Equals(".hex", StringComparison.OrdinalIgnoreCase))
        {
            throw new McuImageException($"Intel HEX files are not supported: '{path}'. Use a binary file.");
        }
    }

    private static void RejectSignatureOutputCollision(string signatureOutput, params string?[] inputPaths)
    {
        string fullSignatureOutput = Path.GetFullPath(signatureOutput);
        StringComparison comparison = OperatingSystem.IsWindows()
            ? StringComparison.OrdinalIgnoreCase
            : StringComparison.Ordinal;

        if (inputPaths
            .OfType<string>()
            .Any(path => string.Equals(fullSignatureOutput, Path.GetFullPath(path), comparison)))
        {
            throw new McuImageException(
                $"Signature output '{signatureOutput}' must not overwrite an input, image output, or key file.");
        }
    }

    private static string Describe(VerifyResult result) => result switch
    {
        VerifyResult.InvalidMagic => "Invalid image magic; is this an MCUboot image?",
        VerifyResult.InvalidTlvInfoMagic => "Invalid TLV info magic; is this an MCUboot image?",
        VerifyResult.MalformedTlv => "Malformed TLV area; is the image truncated?",
        VerifyResult.InvalidHash => "Image has an invalid hash",
        _ => "No signature found for the given key",
    };

    private static ImageVersion ParseVersion(ArgumentResult result)
    {
        string text = result.Tokens.Count == 1 ? result.Tokens[0].Value : string.Empty;

        if (!ImageVersion.TryParse(text, out ImageVersion version))
        {
            result.AddError($"Invalid version number '{text}', should be maj.min.rev+build with later parts optional.");
        }

        return version;
    }

    // Integers accept the 0x, 0o and 0b prefixes, as imgtool does.
    private static Option<long> IntegerOption(string name, string alias, string description, long min, long max) =>
        new(name, alias)
        {
            Description = description,
            Required = true,
            CustomParser = result =>
            {
                string text = result.Tokens.Count == 1 ? result.Tokens[0].Value : string.Empty;

                if (!TryParseInteger(text, out long value) || value < min || value > max)
                {
                    result.AddError($"Invalid value '{text}' for {name}: expected an integer from {min} to {max}.");
                }

                return value;
            },
        };

    private static bool TryParseInteger(string text, out long value)
    {
        int radix = text.Length > 2 && text[0] == '0'
            ? char.ToLowerInvariant(text[1]) switch { 'x' => 16, 'o' => 8, 'b' => 2, _ => 10 }
            : 10;

        if (radix == 10)
        {
            return long.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out value);
        }

        try
        {
            value = text[2] is '+' or '-' ? -1 : Convert.ToInt64(text[2..], radix);
            return value >= 0;
        }
        catch (Exception ex) when (ex is FormatException or OverflowException or ArgumentException)
        {
            value = 0;
            return false;
        }
    }
}
