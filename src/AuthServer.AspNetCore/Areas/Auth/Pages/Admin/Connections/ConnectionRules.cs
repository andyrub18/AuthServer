namespace AuthServer.AspNetCore.Areas.Auth.Pages.Admin.Connections;

/// <summary>Which users a connection signs in, and how: the fields that its two forms share.</summary>
public class ConnectionRules
{
    /// <summary>One per line. ConnectionService checks them.</summary>
    public string? Domains { get; set; }

    public bool CreateUsers { get; set; }

    public bool Required { get; set; }

    public bool TrustsSecondFactor { get; set; }

    public bool Enabled { get; set; }
}
