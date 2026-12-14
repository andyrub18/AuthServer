namespace AuthServer.Core;

/// <summary>An expected failure with a stable code, for the admin API (<c>user.email_taken</c>), and a message, for people.</summary>
public sealed record AdminError(string Code, string Message);

/// <summary>The outcome of an administration operation: either success or a list of messages to show.</summary>
public sealed record AdminResult(IReadOnlyList<string> Errors)
{
    public bool Succeeded => Errors.Count == 0;

    /// <summary>The failure's stable code, when it has one (ADR-0004); null on success.</summary>
    public string? Code { get; init; }

    public static AdminResult Success() => new([]);

    public static AdminResult Failure(params IEnumerable<string> errors) => new([.. errors]);

    public static AdminResult Failure(AdminError error, params IEnumerable<string> details) =>
        new([error.Message, .. details]) { Code = error.Code };
}

/// <inheritdoc cref="AdminResult" />
public sealed record AdminResult<T>(T? Value, IReadOnlyList<string> Errors)
{
    public bool Succeeded => Errors.Count == 0;

    /// <inheritdoc cref="AdminResult.Code" />
    public string? Code { get; init; }

    public static AdminResult<T> Success(T value) => new(value, []);

    public static AdminResult<T> Failure(params IEnumerable<string> errors) => new(default, [.. errors]);

    public static AdminResult<T> Failure(AdminError error, params IEnumerable<string> details) =>
        new(default, [error.Message, .. details]) { Code = error.Code };
}
