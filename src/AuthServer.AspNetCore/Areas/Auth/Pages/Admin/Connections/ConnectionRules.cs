using Microsoft.AspNetCore.Mvc.ModelBinding;

namespace AuthServer.AspNetCore.Areas.Auth.Pages.Admin.Connections;

/// <summary>Which users a connection signs in, and how: the fields that its two forms share.</summary>
public class ConnectionRules
{
    /// <summary>One per line. ConnectionService checks them.</summary>
    public string? Domains { get; set; }

    public bool CreateUsers { get; set; }

    public bool Required { get; set; }

    public bool TrustsSecondFactor { get; set; }

    /// <summary>False for a directory, which has no second factor to trust: the form leaves the field out. Never bound.</summary>
    [BindNever]
    public bool HasSecondFactor { get; set; } = true;

    public bool Enabled { get; set; }
}
