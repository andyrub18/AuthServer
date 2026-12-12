namespace AuthServer.AspNetCore.Areas.Auth.Pages.Admin;

/// <summary>Lists edited as text areas, one value per line.</summary>
internal static class TextLines
{
    public static string[] Split(string? text) =>
        text?.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries) ?? [];

    public static string Join(IEnumerable<string> values) => string.Join('\n', values);
}
