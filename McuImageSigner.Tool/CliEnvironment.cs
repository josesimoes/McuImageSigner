using System.Text;

namespace McuImageSigner.Tool;

/// <summary>What the commands need from the process, so that tests can supply their own.</summary>
public sealed class CliEnvironment
{
    public const string PassphraseVariable = "MCUSIGN_PASSPHRASE";

    public required TextWriter Out { get; init; }

    public required TextWriter Error { get; init; }

    public Func<string, string?> GetVariable { get; init; } = _ => null;

    public bool IsInteractive { get; init; }

    public Func<string, string> Prompt { get; init; } = _ => string.Empty;

    public static CliEnvironment FromProcess() => new()
    {
        Out = Console.Out,
        Error = Console.Error,
        GetVariable = Environment.GetEnvironmentVariable,
        IsInteractive = !Console.IsInputRedirected,
        Prompt = ReadSecret,
    };

    private static string ReadSecret(string prompt)
    {
        Console.Error.Write(prompt);
        StringBuilder secret = new();

        while (true)
        {
            ConsoleKeyInfo key = Console.ReadKey(intercept: true);

            if (key.Key == ConsoleKey.Enter)
            {
                Console.Error.WriteLine();
                return secret.ToString();
            }

            if (key.Key == ConsoleKey.Backspace)
            {
                if (secret.Length > 0)
                {
                    secret.Length--;
                }
            }
            else if (!char.IsControl(key.KeyChar))
            {
                secret.Append(key.KeyChar);
            }
        }
    }
}
