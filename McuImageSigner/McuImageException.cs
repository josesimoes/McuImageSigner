namespace McuImageSigner;

/// <summary>An image, key or option that cannot be processed.</summary>
public class McuImageException : Exception
{
    /// <summary>Creates the exception.</summary>
    public McuImageException(string message)
        : base(message)
    {
    }

    /// <summary>Creates the exception, keeping the cause.</summary>
    public McuImageException(string message, Exception innerException)
        : base(message, innerException)
    {
    }
}
