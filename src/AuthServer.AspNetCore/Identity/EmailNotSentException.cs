using AuthServer.Core.ActionTokens;

namespace AuthServer.AspNetCore.Identity;

/// <summary>
/// An emailed link couldn't be sent (ADR-0013). It names the user by id and the sender's failure by type: never the address nor the
/// mail server's answer, which quotes it. It holds no inner exception, since a log prints those too.
/// </summary>
internal sealed class EmailNotSentException(ActionPurpose purpose, Guid userId, string error)
    : Exception($"The {purpose} link for user {userId} couldn't be sent ({error}).");
