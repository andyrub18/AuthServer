using System.Text.Json;
using System.Text.RegularExpressions;

namespace AuthServer.IntegrationTests;

/// <summary>ADR-0034: the image comes with the notices of the packages in it, as their licenses ask.</summary>
public sealed class ThirdPartyNoticesTests
{
    [Fact]
    public void Every_package_that_the_server_ships_is_named_in_the_notices()
    {
        var root = new DirectoryInfo(AppContext.BaseDirectory);
        while (root is not null && !File.Exists(Path.Combine(root.FullName, "AuthServer.slnx")))
            root = root.Parent;
        var notices = File.ReadAllText(Path.Combine(root!.FullName, "THIRD-PARTY-NOTICES.txt"));
        using var host = JsonDocument.Parse(File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "AuthServer.Host.deps.json")));

        var packages = host.RootElement.GetProperty("libraries").EnumerateObject()
            .Where(library => library.Value.GetProperty("type").GetString() == "package").Select(library => library.Name.Split('/')[0]).ToList();
        var named = Regex.Matches(notices, "^  ([A-Za-z0-9.]+)", RegexOptions.Multiline).Select(match => match.Groups[1].Value).ToList();

        Assert.Contains("ITfoxtec.Identity.Saml2", packages);
        Assert.All(packages, package => Assert.Contains(package, named));
        // Nor one that left. A license's own indented words have no dot.
        Assert.All(named.Where(name => name.Contains('.')), name => Assert.Contains(name, packages));
    }
}
