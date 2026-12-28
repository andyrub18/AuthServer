namespace AuthServer.AspNetCore.Scim;

/// <summary>
/// An attribute as SCIM writes it (RFC 7644, 3.5.2 and 3.10): <c>userName</c>, <c>name.familyName</c>,
/// <c>emails[type eq "work"].value</c>, each with or without the User schema's URN in front (ADR-0032).
/// </summary>
/// <param name="Attribute">
/// The attribute, without the User schema's URN. Another schema's keeps its URN, so it's never taken for one of ours. Empty when the text
/// is the User schema's URN alone: the user itself.
/// </param>
/// <param name="Filter">What stands between the brackets, not read yet: only an attribute that AuthServer keeps needs it read.</param>
internal sealed record ScimPath(string Attribute, string? Filter, string? SubAttribute)
{
    public bool Is(string attribute) => string.Equals(Attribute, attribute, StringComparison.OrdinalIgnoreCase);

    public bool IsSub(string subAttribute) => string.Equals(SubAttribute, subAttribute, StringComparison.OrdinalIgnoreCase);

    // The filter can hold an email address.
    public override string ToString() => nameof(ScimPath);

    /// <summary>The path that <paramref name="text"/> is, or null when it isn't one.</summary>
    public static ScimPath? Read(string text)
    {
        var scanner = new ScimScanner(text);
        return scanner.TryReadPath(out var path) && scanner.AtEnd ? path : null;
    }
}

/// <summary>A value in a filter: a text, or true or false. Neither for a number or null, which nothing here compares with.</summary>
internal readonly record struct ScimLiteral(string? Text, bool? Flag)
{
    // It can be an email address.
    public override string ToString() => nameof(ScimLiteral);
}

/// <summary>One condition of a filter: <c>path eq value</c>, or a path with brackets alone, which has no value.</summary>
internal sealed record ScimCondition(ScimPath Path, ScimLiteral? Value)
{
    // The value can be an email address.
    public override string ToString() => nameof(ScimCondition);

    /// <summary>
    /// The conditions of a filter, all of which must hold: <c>eq</c> joined by <c>and</c>, which is all that directories use. Null for
    /// anything else: other operators, <c>or</c>, <c>not</c> and parentheses.
    /// </summary>
    public static IReadOnlyList<ScimCondition>? ReadAll(string filter)
    {
        var conditions = new List<ScimCondition>();
        var scanner = new ScimScanner(filter);
        do
        {
            scanner.SkipSpaces();
            if (!scanner.TryReadPath(out var path))
                return null;

            var spaced = scanner.SkipSpaces();
            if (spaced && scanner.TryReadWord("eq"))
            {
                if (!scanner.SkipSpaces() || !scanner.TryReadLiteral(out var value))
                    return null;
                conditions.Add(new ScimCondition(path, value));
                spaced = scanner.SkipSpaces();
            }
            else if (path is { Filter: not null, SubAttribute: null })
            {
                conditions.Add(new ScimCondition(path, null));
            }
            else
            {
                return null;
            }

            if (scanner.AtEnd)
                return conditions;
            if (!spaced)
                return null;
        }
        while (scanner.TryReadWord("and"));

        return null;
    }
}

/// <summary>Reads paths and filters from left to right, once: its work grows with the text's length, whatever the text.</summary>
internal ref struct ScimScanner(string text)
{
    private const string UrnPrefix = "urn:";

    private int _position;

    public readonly bool AtEnd => _position == text.Length;

    /// <summary>True when there was at least one.</summary>
    public bool SkipSpaces()
    {
        var start = _position;
        while (!AtEnd && text[_position] == ' ')
            _position++;
        return _position > start;
    }

    /// <summary>An operator, in any case, which a space or the end follows.</summary>
    public bool TryReadWord(string word)
    {
        var end = _position + word.Length;
        if (end > text.Length || !text.AsSpan(_position, word.Length).Equals(word, StringComparison.OrdinalIgnoreCase)
            || (end < text.Length && text[end] != ' '))
            return false;
        _position = end;
        return true;
    }

    public bool TryReadPath(out ScimPath path)
    {
        path = new ScimPath(string.Empty, null, null);
        var (attribute, subAttribute) = (string.Empty, (string?)null);
        if (text.AsSpan(_position).StartsWith(UrnPrefix, StringComparison.OrdinalIgnoreCase))
        {
            // The URN holds dots itself ("2.0"), so what follows the schema's name is told apart by the schema.
            var start = _position;
            while (!AtEnd && (IsNameCharacter(text[_position]) || text[_position] is ':' or '.'))
                _position++;
            var urn = text[start.._position];
            if (!urn.StartsWith(ScimSchemas.User, StringComparison.OrdinalIgnoreCase)
                || (urn.Length > ScimSchemas.User.Length && urn[ScimSchemas.User.Length] != ':'))
            {
                attribute = urn;
            }
            else if (urn.Length > ScimSchemas.User.Length)
            {
                var inner = new ScimScanner(urn[(ScimSchemas.User.Length + 1)..]);
                if (!inner.TryReadName(out attribute) || (!inner.AtEnd && !inner.TryReadSubAttribute(out subAttribute)) || !inner.AtEnd)
                    return false;
            }
        }
        else if (!TryReadName(out attribute))
        {
            return false;
        }

        string? filter = null;
        if (subAttribute is null && !AtEnd && text[_position] == '[' && !TryReadBrackets(out filter))
            return false;
        if (subAttribute is null && !AtEnd && text[_position] == '.' && !TryReadSubAttribute(out subAttribute))
            return false;

        path = new ScimPath(attribute, filter, subAttribute);
        return true;
    }

    public bool TryReadLiteral(out ScimLiteral literal)
    {
        literal = default;
        if (AtEnd)
            return false;

        var start = _position;
        if (text[start] == '"')
        {
            if (!SkipString() || !ScimJson.TryUnescape(text.AsSpan(start, _position - start), out var value))
                return false;
            literal = new ScimLiteral(value, null);
            return true;
        }

        while (!AtEnd && (char.IsAsciiLetterOrDigit(text[_position]) || text[_position] is '-' or '+' or '.'))
            _position++;
        var word = text.AsSpan(start, _position - start);
        if (ScimJson.ReadFlag(word) is { } flag)
            literal = new ScimLiteral(null, flag);
        return !word.IsEmpty;
    }

    private bool TryReadSubAttribute(out string? name)
    {
        // Past the dot.
        _position++;
        var read = TryReadName(out var found);
        name = read ? found : null;
        return read;
    }

    private bool TryReadName(out string name)
    {
        var start = _position;
        while (!AtEnd && IsNameCharacter(text[_position]))
            _position++;
        name = text[start.._position];
        return name.Length > 0 && (char.IsAsciiLetter(name[0]) || name[0] == '$');
    }

    private bool TryReadBrackets(out string? filter)
    {
        filter = null;
        var start = ++_position;
        while (!AtEnd)
        {
            if (text[_position] == '"')
            {
                if (!SkipString())
                    return false;
                continue;
            }

            if (text[_position++] == ']')
            {
                filter = text[start..(_position - 1)];
                return true;
            }
        }

        return false;
    }

    // From a quote to past the one that ends it.
    private bool SkipString()
    {
        for (_position++; _position < text.Length; _position++)
        {
            if (text[_position] == '\\')
            {
                _position++;
            }
            else if (text[_position] == '"')
            {
                _position++;
                return true;
            }
        }

        // A backslash at the very end steps past it.
        _position = text.Length;
        return false;
    }

    private static bool IsNameCharacter(char character) => char.IsAsciiLetterOrDigit(character) || character is '-' or '_' or '$';
}
