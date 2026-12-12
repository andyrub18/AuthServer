namespace AuthServer.Core;

/// <summary>The outcome of an administration operation: either success or a list of messages to show.</summary>
public sealed record AdminResult(IReadOnlyList<string> Errors)
{
    public bool Succeeded => Errors.Count == 0;

    public static AdminResult Success() => new([]);

    public static AdminResult Failure(params IEnumerable<string> errors) => new([.. errors]);
}

/// <inheritdoc cref="AdminResult" />
public sealed record AdminResult<T>(T? Value, IReadOnlyList<string> Errors)
{
    public bool Succeeded => Errors.Count == 0;

    public static AdminResult<T> Success(T value) => new(value, []);

    public static AdminResult<T> Failure(params IEnumerable<string> errors) => new(default, [.. errors]);
}
