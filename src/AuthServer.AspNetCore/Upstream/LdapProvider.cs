using System.Security.Authentication;
using System.Security.Cryptography;
using System.Text;
using AuthServer.Core.Connections;
using AuthServer.Core.Tenancy;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace AuthServer.AspNetCore.Upstream;

/// <summary>How far a call to a directory got: what the console's "Test" button says.</summary>
internal enum LdapStep
{
    /// <summary>All the way.</summary>
    Done,

    /// <summary>The operator doesn't allow this server, or no longer: it isn't called.</summary>
    NotAllowed,

    /// <summary>The connection was turned off or deleted since the page was shown: its server isn't called.</summary>
    Off,

    /// <summary>The service account's password can't be read any more (<see cref="IConnectionStore.FindSecretAsync"/>).</summary>
    Secret,

    /// <summary>No answer in time, or not one of LDAP over TLS.</summary>
    Network,

    Certificate,

    /// <summary>The directory refused the service account.</summary>
    Account,

    /// <summary>It refused it as many times as it may: it isn't called until 30 minutes have passed, or the account changes here (ADR-0036).</summary>
    AccountStopped,

    /// <summary>The directory refused the search: there's no such base, or the account can't read it.</summary>
    Base,
}

/// <summary>The directory answered, and a step before the person's own password failed. Its text names nothing of the directory's.</summary>
internal sealed class LdapStepException(LdapStep step, LdapResult? result = null) : Exception($"The step {step} failed.")
{
    public LdapStep Step { get; } = step;

    public int? Code { get; } = result?.Code;
}

/// <summary>
/// Has a tenant's directory check a password that was typed here (ADR-0035): the service account finds the person by their address, and the
/// directory is given their name and the password. Who that is in this tenant is ADR-0030's to say, as after any provider's answer.
/// </summary>
/// <remarks>
/// The directory counts wrong passwords, and locks the account at its own number. So what it may have counted counts here too, for the person
/// and, from its first refusal on, for the service account (ADR-0036).
/// </remarks>
internal sealed partial class LdapProvider(
    IConnectionStore connections,
    IDirectoryAttemptStore attempts,
    ITenantContext tenants,
    IOptions<LdapSettings> settings,
    TimeProvider timeProvider,
    ILogger<LdapProvider> logger)
{
    // The errors of an event about a refusal. The person gets one answer for all of them but the last.
    internal const string NotFound = "not_found";
    internal const string WrongPassword = "wrong_password";
    internal const string PasswordExpired = "password_expired";
    internal const string Disabled = "disabled";
    internal const string LockedOut = "locked_out";
    internal const string TooManyWrong = "too_many_wrong";
    internal const string Unreachable = "unreachable";

    /// <summary>For the whole sign-in: the person is waiting.</summary>
    internal static readonly TimeSpan Patience = TimeSpan.FromSeconds(10);

    /// <summary>How long after the last wrong password they no longer count.</summary>
    internal static readonly TimeSpan CountedFor = TimeSpan.FromMinutes(30);

    /// <summary>
    /// In UTF-8. No directory's password is longer (Active Directory's have 256 characters at most), and a long one would be a way to ask who
    /// is there: a directory hangs up on it, or takes its time, only when it's sent.
    /// </summary>
    internal const int MaxPasswordBytes = 1024;

    /// <summary>As the users' own addresses here.</summary>
    internal const int MaxAddressLength = 256;

    private const string Mail = "mail";
    private const string FirstName = "givenName";
    private const string LastName = "sn";

    /// <summary>
    /// Whether the directory knows this person by this password. Each refusal takes as many calls as the others, whether or not there's such a
    /// person. <paramref name="password"/> goes to the directory alone, as typed.
    /// </summary>
    /// <param name="shown">The connection as the page read it.</param>
    /// <param name="address">As typed: the person's address, or in Active Directory their user name when it's written as one.</param>
    /// <returns>With the connection as it was read for this call: what comes next follows its rules, not those of when the page was shown.</returns>
    /// <remarks>
    /// The browser can't stop it: an attempt that was sent is counted, even if whoever sent it has gone.
    /// </remarks>
    public async Task<(UpstreamResult Result, ConnectionDetails Connection)> AskAsync(ConnectionDetails shown, string address, string password)
    {
        ArgumentNullException.ThrowIfNull(shown);
        ArgumentNullException.ThrowIfNull(address);
        ArgumentException.ThrowIfNullOrEmpty(password);

        // Whoever it's for, so the answer says nothing of them.
        if (Encoding.UTF8.GetByteCount(password) > MaxPasswordBytes)
            return (Refused(WrongPassword), shown);
        if (address.Length > MaxAddressLength)
            return (Refused(NotFound), shown);

        var connection = shown;
        using var time = new CancellationTokenSource(Patience, timeProvider);
        try
        {
            // The page read it before this request waited its turn (ADR-0023), which can take minutes: it may be off since, or have another
            // server, which alone must get the password stored now.
            var (stored, refused) = await ReadAsync(shown.Id, time.Token);
            if (stored is not { Connection: { Enabled: true, Ldap: not null } current })
                throw new LdapStepException(LdapStep.Off);
            connection = current;
            return (await AskAsync(stored, refused, address, password, time.Token), connection);
        }
        catch (Exception exception) when (IsUnreachable(exception))
        {
            var (step, code) = Failure(exception);
            LogUnreachable(logger, connection.Id, step, code, exception.GetType().Name);
            return (new UpstreamResult(UpstreamOutcome.Unreachable, null, Error: Unreachable), connection);
        }
    }

    private async Task<UpstreamResult> AskAsync(
        ConnectionWithSecret stored, DirectoryAttempt? refused, string address, string password, CancellationToken cancellationToken)
    {
        var connection = stored.Connection;
        // Another domain's address is nobody's business there. This says nothing of the person: the sign-in page treats domains apart too.
        if (UpstreamClaims.Trusted(connection, address.Trim()) is not { } typed)
            return Refused(NotFound);

        var ldap = connection.Ldap!;
        await using var directory = await OpenAsync(stored, refused, cancellationToken);
        var person = await FindAsync(directory, ldap, typed, cancellationToken) is [var only] ? only : null;
        var subject = person is null ? null : IdOf(ldap.DirectoryType, person);
        if (person is not null && subject is null)
            LogNoId(logger, connection.Id);

        if (person is { Name.Length: 0 })
            throw new LdapProtocolException("A person without a name.");

        var attempt = subject is null ? null : await TakeAsync(connection, subject, ldap.MaxWrongPasswords);
        if (attempt is { } count)
            return await BindAsync(connection, directory, person!, subject!, count, typed, password, cancellationToken);

        await BindNobodyAsync(directory, ldap, password, cancellationToken);
        return Refused(subject is null ? NotFound : TooManyWrong);
    }

    /// <summary>Makes the calls that a sign-in starts with, for someone who isn't there.</summary>
    /// <returns>The step that failed, with the directory's result code when it gave one.</returns>
    public async Task<(LdapStep Step, int? Code)> TestAsync(ConnectionDetails connection)
    {
        ArgumentNullException.ThrowIfNull(connection);

        using var time = new CancellationTokenSource(Patience, timeProvider);
        try
        {
            // One that is off too: that's when it's set up.
            var (stored, refused) = await ReadAsync(connection.Id, time.Token);
            if (stored is not { Connection.Ldap: { } ldap })
                return (LdapStep.Off, null);
            await using var directory = await OpenAsync(stored, refused, time.Token);
            await FindAsync(directory, ldap, $"{Guid.NewGuid():N}@test.invalid", time.Token);
            return (LdapStep.Done, null);
        }
        catch (Exception exception) when (IsUnreachable(exception))
        {
            return Failure(exception);
        }
    }

    // The connection as it is now, and what the directory refused of its service account. The refusals first: a new password clears them, so
    // read after it they would let an old one through as if nothing had been refused.
    private async Task<(ConnectionWithSecret? Stored, DirectoryAttempt? Refused)> ReadAsync(Guid id, CancellationToken cancellationToken)
    {
        var refused = await attempts.FindAsync(id, DirectoryAttempt.ServiceAccount, cancellationToken);
        return (await connections.FindWithSecretAsync(id, cancellationToken), refused);
    }

    // The service account's own sign-in there. Nothing is called that the operator doesn't allow now, whatever was allowed before.
    private async Task<LdapConnection> OpenAsync(ConnectionWithSecret stored, DirectoryAttempt? refused, CancellationToken cancellationToken)
    {
        var (connection, secret) = stored;
        var ldap = connection.Ldap!;
        if (!settings.Value.Allows(tenants.Current, ldap.Host, ldap.Port))
            throw new LdapStepException(LdapStep.NotAllowed);
        if (secret is null)
            throw new LdapStepException(LdapStep.Secret);

        // Anyone can start a sign-in: with a password that the directory refuses, each would bring the account closer to its lock there.
        if (refused is not null && refused.Count >= ldap.MaxWrongPasswords && refused.LastAt > timeProvider.GetUtcNow() - CountedFor)
            throw new LdapStepException(LdapStep.AccountStopped);

        var directory = await LdapConnection.ConnectAsync(ldap.Host, ldap.Port, connection.Certificates, cancellationToken);
        try
        {
            // Once more: those that were already on their way may have been refused while this one was connecting.
            var isInDoubt = refused is not null
                || await attempts.FindAsync(connection.Id, DirectoryAttempt.ServiceAccount, cancellationToken) is not null;
            await SignInAsync(directory, connection, secret, isInDoubt, cancellationToken);
            return directory;
        }
        catch
        {
            await directory.DisposeAsync();
            throw;
        }
    }

    // While all is well, a refusal is counted once it's there: counted before, right passwords sent at once would use the number up. So no answer
    // counts nothing then: a directory that hangs would stop everyone's sign-in for 30 minutes. Once one was refused, the next ones are counted
    // first, as people's are, until one is accepted: even when the 30 minutes have passed.
    private async Task SignInAsync(
        LdapConnection directory, ConnectionDetails connection, string secret, bool isInDoubt, CancellationToken cancellationToken)
    {
        const string account = DirectoryAttempt.ServiceAccount;
        int? attempt = null;
        if (isInDoubt)
            attempt = await TakeAsync(connection, account, connection.Ldap!.MaxWrongPasswords) ?? throw new LdapStepException(LdapStep.AccountStopped);

        var result = await BindAsync(directory, connection.Id, account, attempt, connection.ClientId!, secret, cancellationToken);
        if (result.Code == LdapResult.Success)
            return;

        // Those that were on their way count too, even past the number. Not against a password typed here since: this isn't the one refused.
        if (attempt is null
            && await connections.FindWithSecretAsync(connection.Id, CancellationToken.None) is { } now
            && (now.Connection.ClientId, now.Secret) == (connection.ClientId, secret))
            await TakeAsync(connection, account, int.MaxValue);
        throw new LdapStepException(LdapStep.Account, result);
    }

    // The directory counts for as long, from when it gets the password, which can be as late as this request's end.
    private Task<int?> TakeAsync(ConnectionDetails connection, string subject, int most)
    {
        var now = timeProvider.GetUtcNow();
        return attempts.TakeAsync(connection.Id, subject, most, now + Patience, now - CountedFor, CancellationToken.None);
    }

    private static async Task<IReadOnlyList<LdapEntry>> FindAsync(
        LdapConnection directory, LdapServer ldap, string address, CancellationToken cancellationToken)
    {
        string[] names = ldap.DirectoryType is LdapDirectoryType.ActiveDirectory ? [Mail, "userPrincipalName"] : [Mail];
        var (result, entries) = await directory.SearchAsync(
            ldap.BaseDn, names, address, [IdAttribute(ldap.DirectoryType), Mail, FirstName, LastName], Patience, cancellationToken);
        return result.Code switch
        {
            LdapResult.Success => entries,
            // There are more than it gave, however few it gave: nobody can say whose address it is.
            LdapResult.SizeLimitExceeded => [],
            _ => throw new LdapStepException(LdapStep.Base, result),
        };
    }

    private async Task<UpstreamResult> BindAsync(
        ConnectionDetails connection, LdapConnection directory, LdapEntry person, string subject, int count, string typed, string password,
        CancellationToken cancellationToken)
    {
        var result = await BindAsync(directory, connection.Id, subject, count, person.Name, password, cancellationToken);
        if (result.Code == LdapResult.Success)
        {
            return new UpstreamResult(UpstreamOutcome.Accepted, null, new UpstreamAnswer(
                new ExternalIdentity(subject, AddressOf(connection, person, typed), person.Text(FirstName), person.Text(LastName)), SecondFactor: false));
        }

        var error = ErrorOf(connection.Ldap!.DirectoryType, result);
        // The password was right: the directory asks to change it, which people do there.
        if (error == PasswordExpired)
            await attempts.GiveBackAsync(connection.Id, subject, 1, CancellationToken.None);
        if (result.Code != LdapResult.InvalidCredentials)
            LogRefusal(logger, connection.Id, result.Code);
        return Refused(error);
    }

    // The time of a wrong password, for someone who isn't there or whose password isn't sent. The typed one never goes with another name:
    // one as long does.
    private static Task BindNobodyAsync(LdapConnection directory, LdapServer ldap, string typed, CancellationToken cancellationToken) =>
        BindAsync(
            directory, $"cn={Guid.NewGuid():N},{ldap.BaseDn}", RandomNumberGenerator.GetHexString(Encoding.UTF8.GetByteCount(typed)), cancellationToken);

    // A password that was counted, null when it wasn't. Without an answer the count stays: the directory has the password, and may have
    // counted it.
    private async Task<LdapResult> BindAsync(
        LdapConnection directory, Guid connectionId, string subject, int? count, string name, string password, CancellationToken cancellationToken)
    {
        LdapResult result;
        try
        {
            result = await BindAsync(directory, name, password, cancellationToken);
        }
        catch (LdapStepException) when (count is not null)
        {
            // It says itself that it didn't check it.
            await attempts.GiveBackAsync(connectionId, subject, 1, CancellationToken.None);
            throw;
        }

        // Back to zero, as in the directory. Attempts that began after this one still count.
        if (result.Code == LdapResult.Success && count is { } before)
            await attempts.GiveBackAsync(connectionId, subject, before, CancellationToken.None);
        return result;
    }

    // Whoever it's for, a directory that has no time for it didn't check the password.
    private static async Task<LdapResult> BindAsync(LdapConnection directory, string name, string password, CancellationToken cancellationToken)
    {
        var result = await directory.BindAsync(name, password, cancellationToken);
        return result.Code is LdapResult.Busy or LdapResult.Unavailable ? throw new LdapStepException(LdapStep.Network, result) : result;
    }

    private static string IdAttribute(LdapDirectoryType type) => type is LdapDirectoryType.ActiveDirectory ? "objectGUID" : "entryUUID";

    // One value, that never changes and is never given again: 16 bytes in Active Directory, text elsewhere (RFC 4530).
    internal static string? IdOf(LdapDirectoryType type, LdapEntry person)
    {
        if (person.Values(IdAttribute(type)) is not [var value])
            return null;

        var id = type is LdapDirectoryType.ActiveDirectory
            ? value.Length == 16 ? new Guid(value) : Guid.Empty
            : Guid.TryParse(Encoding.UTF8.GetString(value), out var parsed) ? parsed : Guid.Empty;
        return id == Guid.Empty ? null : id.ToString();
    }

    // The directory's word on the address, when it's one that the connection answers for. Of several, the one that was typed. A user name
    // that looks like one isn't: nobody receives email there, or someone else does.
    internal static string? AddressOf(ConnectionDetails connection, LdapEntry person, string typed)
    {
        var addresses = person.Values(Mail).Select(value => Encoding.UTF8.GetString(value).Trim()).ToList();
        var mine = addresses.Find(address => string.Equals(address, typed, StringComparison.OrdinalIgnoreCase));
        return UpstreamClaims.Trusted(connection, mine ?? (addresses is [var only] ? only : null));
    }

    // Active Directory's reasons, from its text: "80090308: LdapErr: DSID-0C09042A, comment: AcceptSecurityContext error, data 52e, v3839".
    internal static string ErrorOf(LdapDirectoryType type, LdapResult result)
    {
        if (type is not LdapDirectoryType.ActiveDirectory || result.Code != LdapResult.InvalidCredentials)
            return WrongPassword;

        const string before = " data ";
        var start = result.Text.IndexOf(before, StringComparison.Ordinal);
        var reason = start < 0 ? string.Empty : result.Text[(start + before.Length)..].Split(',')[0].Trim();
        return reason switch
        {
            // It says these two only when the password was right.
            "532" or "773" => PasswordExpired,
            // Not at this hour, not from here, disabled, and an account past its own end.
            "530" or "531" or "533" or "701" => Disabled,
            "775" => LockedOut,
            _ => WrongPassword,
        };
    }

    private static UpstreamResult Refused(string error) => new(UpstreamOutcome.Refused, null, Error: error);

    // The network, TLS, the format, the time, and the steps before the person's password: nobody's password is wrong.
    private static bool IsUnreachable(Exception exception) =>
        exception is IOException or System.Net.Sockets.SocketException or AuthenticationException or OperationCanceledException
            or LdapProtocolException or LdapStepException or CryptographicException;

    private static (LdapStep Step, int? Code) Failure(Exception exception) => exception switch
    {
        LdapStepException step => (step.Step, step.Code),
        // .NET's own check of the certificate. With another inside, TLS itself failed: no version or cipher in common, for instance.
        AuthenticationException { InnerException: null } => (LdapStep.Certificate, null),
        _ => (LdapStep.Network, null),
    };

    [LoggerMessage(LogLevel.Warning,
        "Connection {ConnectionId}'s directory couldn't be used: step {Step}, result code {Code} ({ExceptionType}). The console's Test button says more.")]
    private static partial void LogUnreachable(ILogger logger, Guid connectionId, LdapStep step, int? code, string exceptionType);

    [LoggerMessage(LogLevel.Warning,
        "Connection {ConnectionId}'s directory gave someone without a lasting id: its type may be the wrong one, or its service account can't read the attribute.")]
    private static partial void LogNoId(ILogger logger, Guid connectionId);

    [LoggerMessage(LogLevel.Warning, "Connection {ConnectionId}'s directory refused a password with result code {Code}, which isn't the usual 49.")]
    private static partial void LogRefusal(ILogger logger, Guid connectionId, int code);
}
