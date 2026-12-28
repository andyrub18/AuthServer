using System.Globalization;
using AuthServer.Core.Directories;
using Microsoft.AspNetCore.Http;

namespace AuthServer.AspNetCore.Scim;

/// <summary>
/// What a <c>GET /Users</c> asks for (ADR-0032). Its filter is personal data in a URL, which is how directories ask: never log it, nor
/// put it in an answer.
/// </summary>
/// <param name="Search">Null when no user can match, such as two different ids.</param>
/// <param name="StartIndex">The first user's place, from 1.</param>
internal sealed record ScimQuery(DirectorySearch? Search, int StartIndex)
{
    public const int DefaultCount = 100;

    private const string FilterHelp =
        "The filter isn't one that is supported: 'eq', joined by 'and', on id, userName, externalId or emails.value.";

    public override string ToString() => nameof(ScimQuery);

    public static (ScimQuery? Query, ScimError? Error) Read(IQueryCollection query)
    {
        ArgumentNullException.ThrowIfNull(query);
        if (!TryReadNumber(query, "startIndex", 1, out var startIndex) || !TryReadNumber(query, "count", DefaultCount, out var count))
            return (null, ScimError.InvalidValue("startIndex and count are whole numbers."));

        // RFC 7644, 3.4.2.4: a start before the first is the first, and a negative count is none.
        startIndex = Math.Max(startIndex, 1);
        var page = new DirectorySearch(Skip: startIndex - 1, Take: Math.Clamp(count, 0, DirectoryService.MaxPageSize));

        // One that is there but empty is refused below: answered with every user, a directory would take the first for the one it wanted.
        if (!query.TryGetValue("filter", out var filter))
            return (new ScimQuery(page, startIndex), null);
        if (ScimCondition.ReadAll(filter.ToString()) is not { } conditions)
            return (null, ScimError.InvalidFilter(FilterHelp));

        DirectorySearch? search = page;
        foreach (var condition in conditions)
        {
            var (known, narrowed) = Narrow(search, condition);
            if (!known)
                return (null, ScimError.InvalidFilter(FilterHelp));
            search = narrowed;
        }

        return (new ScimQuery(search, startIndex), null);
    }

    // The search with one more condition; null once nothing can match. Every condition is read all the same: a wrong one is refused.
    private static (bool Known, DirectorySearch? Search) Narrow(DirectorySearch? search, ScimCondition condition)
    {
        var (path, value) = condition;
        if (path.Is("emails"))
            return NarrowByEmail(search, path, value);
        if (path is not { Filter: null, SubAttribute: null } || value?.Text is not { } text)
            return (false, null);

        // An id that isn't one of ours is nobody's.
        if (path.Is("id"))
            return (true, search is not null && Guid.TryParse(text, out var id) && (search.Id ?? id) == id ? search with { Id = id } : null);
        // The same in any case.
        if (path.Is("userName"))
            return (true, search is not null && Agrees(search.UserName, text) ? search with { UserName = text } : null);
        if (path.Is("externalId"))
            return (true, search is not null && (search.ExternalId ?? text) == text ? search with { ExternalId = text } : null);
        return (false, null);
    }

    private static bool Agrees(string? before, string now) => before is null || string.Equals(before, now, StringComparison.OrdinalIgnoreCase);

    // emails eq, emails.value eq, emails[type eq "work"].value eq, and emails[type eq "work" and value eq "…"]. A user's one address is the
    // work one and the primary one.
    private static (bool Known, DirectorySearch? Search) NarrowByEmail(DirectorySearch? search, ScimPath path, ScimLiteral? value)
    {
        List<string> addresses = [];
        if (value is { } compared)
        {
            if (compared.Text is null || (path.SubAttribute is not null && !path.IsSub("value")))
                return (false, null);
            addresses.Add(compared.Text);
        }

        if (path.Filter is not null)
        {
            if (ScimCondition.ReadAll(path.Filter) is not { } conditions)
                return (false, null);
            foreach (var (part, partValue) in conditions)
            {
                if (part is not { Filter: null, SubAttribute: null } || partValue is not { } literal)
                    return (false, null);
                if (part.Is("value") && literal.Text is { } address)
                    addresses.Add(address);
                else if (part.Is("type") && literal.Text is { } type)
                    search = string.Equals(type, "work", StringComparison.OrdinalIgnoreCase) ? search : null;
                else if (part.Is("primary") && (literal.Flag ?? ScimJson.ReadFlag(literal.Text)) is { } primary)
                    search = primary ? search : null;
                else
                    return (false, null);
            }
        }

        foreach (var address in addresses)
        {
            search = search is not null && Agrees(search.Email, address) ? search with { Email = address } : null;
        }

        return (true, search);
    }

    private static bool TryReadNumber(IQueryCollection query, string name, int absent, out int number)
    {
        number = absent;
        return !query.TryGetValue(name, out var text)
            || int.TryParse(text.ToString(), NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out number);
    }
}
