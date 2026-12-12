namespace AuthServer.Core.Email;

public sealed class SmtpOptions
{
    /// <summary>When empty, emails are written to the log instead (Development only).</summary>
    public string? Host { get; set; }

    public int Port { get; set; } = 587;

    public SmtpSecurity Security { get; set; } = SmtpSecurity.StartTls;

    public string? UserName { get; set; }

    public string? Password { get; set; }

    public string FromAddress { get; set; } = "no-reply@localhost";

    public string? FromName { get; set; }
}

public enum SmtpSecurity
{
    None,
    StartTls,
    SslOnConnect,
}
