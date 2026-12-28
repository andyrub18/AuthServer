using AuthServer.Core.Audit;
using AuthServer.Core.Email;
using AuthServer.Core.Sessions;
using AuthServer.Core.Users;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Logging;

namespace AuthServer.Core.Connections;

/// <summary>Who a connection's provider says it signed in (ADR-0030), once its answer was checked.</summary>
/// <param name="Subject">The provider's id for the person.</param>
/// <param name="TrustedEmail">Their address, when it counts: in one of the connection's domains, and vouched for as its kind asks. Else null.</param>
/// <param name="FirstName">For a new user only: later sign-ins update nothing.</param>
/// <param name="LastName">As <paramref name="FirstName"/>.</param>
public sealed record ExternalIdentity(string Subject, string? TrustedEmail, string? FirstName = null, string? LastName = null)
{
    /// <summary>Nothing of it: all of it is personal.</summary>
    public override string ToString() => nameof(ExternalIdentity);
}

/// <summary>Whom a provider's answer signs in, or why it signs in no one.</summary>
/// <param name="User">The user; with a <paramref name="Refusal"/>, whom it's about, when that's known.</param>
/// <param name="Refusal">One of <see cref="AuditReasons"/>; null when the user may sign in.</param>
public sealed record ExternalSignIn(User? User, string? Refusal);

/// <summary>How linking one's own account went.</summary>
public enum ExternalLoginAddition
{
    Added,

    /// <summary>The account at the provider is linked to someone, or the user to another one of this connection.</summary>
    AlreadyLinked,

    /// <summary>The user changed since the caller read them, or may not link their account themselves: nothing was stored.</summary>
    Stale,
}

/// <summary>
/// Which user an identity provider's answer is about (ADR-0030): the one linked to it, else the one whose address it vouches for, who is
/// then linked, else a new one if the connection creates them. An administrator is never linked by address: they link their own account
/// from their account page. Each change runs under the user's lock (<see cref="IUserLockStore"/>).
/// </summary>
/// <remarks>
/// A lockout or a blocked password isn't looked at: both protect the password. Names and addresses aren't updated at later sign-ins.
/// </remarks>
public sealed class ExternalLoginService(
    IExternalLoginStore logins,
    ConnectionService connections,
    UserManager<User> userManager,
    UserAdminService users,
    AuthenticatorService authenticators,
    IUserLockStore locks,
    SessionService sessions,
    IEmailSender emailSender,
    EmailComposer emailComposer,
    AuditService audit,
    TimeProvider timeProvider,
    ILogger<ExternalLoginService> logger)
{
    /// <summary>OpenID Connect's own limit on <c>sub</c>.</summary>
    public const int MaxSubjectLength = 255;

    // Create, link, use: what another answer for the same person does in between sends it round again.
    private const int MaxRounds = 5;

    /// <summary>The user's links, the oldest first.</summary>
    public Task<IReadOnlyList<ExternalLoginSummary>> ListAsync(User user, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(user);
        return logins.ListAsync(user.Id, cancellationToken);
    }

    /// <summary>
    /// The user <paramref name="identity"/> signs in through <paramref name="connection"/>, created and linked if need be. Not
    /// cancellable: a caller that hangs up doesn't leave a user half linked. The caller records a refusal, and opens the session.
    /// </summary>
    public async Task<ExternalSignIn> ResolveAsync(ConnectionDetails connection, ExternalIdentity identity)
    {
        ArgumentNullException.ThrowIfNull(connection);
        ArgumentNullException.ThrowIfNull(identity);
        ArgumentException.ThrowIfNullOrEmpty(identity.Subject);

        for (var round = 0; round < MaxRounds; round++)
        {
            var signIn = await FindLinkedAsync(connection, identity)
                ?? await LinkByAddressAsync(connection, identity)
                ?? await CreateAsync(connection, identity);
            if (signIn is not null)
                return signIn;
        }

        return new ExternalSignIn(null, AuditReasons.ProviderRefused);
    }

    // 1. By the link. Null when there's none.
    private async Task<ExternalSignIn?> FindLinkedAsync(ConnectionDetails connection, ExternalIdentity identity)
    {
        if (await logins.FindUserIdAsync(connection.Id, identity.Subject) is not { } id
            || await userManager.FindByIdAsync(id.ToString()) is not { } user)
            return null;

        var now = timeProvider.GetUtcNow();
        var (found, refusal, confirmed) = await locks.RunLockedAsync(user, async () =>
        {
            // Removed since, by an administrator or with its connection: whoever it was linked to isn't who this is any more.
            if (user.DeletedAt is not null || await logins.FindSubjectAsync(connection.Id, user.Id) != identity.Subject)
                return (false, (string?)null, false);
            if (user.DisabledAt is not null)
                return (true, AuditReasons.Disabled, false);
            // Their address's domain has another connection, the only way in: a link made before it was, or at an earlier address, is none.
            if (await connections.FindOnlyWayInAsync(user) is { } only && only != connection.Id)
                return (true, AuditReasons.ProviderRequired, false);

            // An administrator changed their address since (ADR-0007): confirmed, if it's the one the provider vouches for. Otherwise they
            // confirm it with a link, as after the right password, which an administrator sends when their directory changed it (ADR-0033).
            var confirms = !user.EmailConfirmed && IsAddressOf(user, identity.TrustedEmail);
            if (!user.EmailConfirmed && !confirms)
                return (true, AuditReasons.EmailUnconfirmed, false);
            if (confirms)
            {
                user.EmailConfirmed = true;
                Saved(await userManager.UpdateAsync(user));
            }

            await logins.TouchAsync(connection.Id, identity.Subject, now);
            return (true, null, confirms);
        });

        if (!found)
            return null;
        if (confirmed)
        {
            audit.Identify(AuditActor.User(user.Id));
            await RecordVerifiedAsync(user, connection);
        }

        return new ExternalSignIn(user, refusal);
    }

    // 2. By the address, when it counts. Null when nobody has it.
    private async Task<ExternalSignIn?> LinkByAddressAsync(ConnectionDetails connection, ExternalIdentity identity)
    {
        if (identity.TrustedEmail is not { } email)
            return new ExternalSignIn(null, AuditReasons.EmailNotTrusted);
        if (await userManager.FindByEmailAsync(email) is not { } user)
            return null;

        var now = timeProvider.GetUtcNow();
        var link = await locks.RunLockedAsync(user, () => LinkLockedAsync(user, connection, identity, now));
        if (link.Refusal is not null)
            return new ExternalSignIn(user, link.Refusal);
        if (!link.Added)
            return null;

        // The provider proved who this is. The sessions first: if an event can't be written, whoever else had the account is out.
        audit.Identify(AuditActor.User(user.Id));
        if (link.Unproven)
        {
            await sessions.EndAllAsync(user, SessionEndCauses.ExternalLoginAdded, CancellationToken.None);
            await RecordVerifiedAsync(user, connection);
            if (link.AppRemoved)
                await audit.RecordAsync(new AuditRecord(AuditActions.UserMfaRemoved, AuditSubject.User(user.Id)));
            foreach (var passkey in link.PasskeysRemoved)
                await PasskeyService.RecordRemovedAsync(audit, user, passkey);
            foreach (var other in link.LinksRemoved)
                await RecordRemovedAsync(user, other);
        }

        await TellAndRecordAddedAsync(user, connection, tell: link.CouldSignIn, now, link.PasswordRemoved);
        return new ExternalSignIn(user, null);
    }

    private async Task<Link> LinkLockedAsync(User user, ConnectionDetails connection, ExternalIdentity identity, DateTimeOffset now)
    {
        // Erased, or at another address, since they were found.
        if (user.DeletedAt is not null || !IsAddressOf(user, identity.TrustedEmail))
            return Link.Again;
        if (user.DisabledAt is not null)
            return Link.Refused(AuditReasons.Disabled);
        // A connection added by mistake, or by a thief, must not open the console.
        if (user.IsAdministrator)
            return Link.Refused(AuditReasons.AdministratorNotLinked);
        // Linked to another account of this provider: the address was given to someone else there, who isn't this user.
        if (await logins.FindSubjectAsync(connection.Id, user.Id) is { } linked)
            return linked == identity.Subject ? Link.Again : Link.Refused(AuditReasons.EmailNotTrusted);

        var unproven = !user.EmailConfirmed;
        var invited = user.Status is UserStatus.Invited;
        var hadPassword = user.PasswordHash is not null;
        var login = NewLogin(user, connection, identity.Subject, now, usedAt: now);
        if (!await logins.AddAsync(login))
            return Link.Again;

        var (app, passkeys, links) = (false, (IReadOnlyList<Guid>)[], (IReadOnlyList<Guid>)[]);
        if (unproven)
        {
            // Whoever set these never proved the address, and must not keep a way in (ADR-0019).
            (app, passkeys) = await authenticators.RemoveAllLockedAsync(user);
            // Another provider's too: the address may have been changed to someone else's since.
            links = await logins.RemoveOthersAsync(user.Id, login.Id);
            user.PasswordHash = null;
            user.FailedPasswords = 0;
            user.EmailConfirmed = true;
        }

        user.HasExternalLogin = true;
        // A new stamp voids the invitation's link. A user who could sign in already keeps theirs, and so their sessions.
        Saved(unproven || invited ? await userManager.UpdateSecurityStampAsync(user) : await userManager.UpdateAsync(user));
        return new Link(Added: true, Unproven: unproven, CouldSignIn: !unproven && !invited, PasswordRemoved: unproven && hadPassword,
            AppRemoved: app, PasskeysRemoved: passkeys, LinksRemoved: links);
    }

    // 3. A new user, whom the next round links. Null once they exist, whoever created them.
    private async Task<ExternalSignIn?> CreateAsync(ConnectionDetails connection, ExternalIdentity identity)
    {
        if (!connection.CreateUsers)
            return new ExternalSignIn(null, AuditReasons.NoAccount);

        var id = Guid.CreateVersion7();
        audit.Identify(AuditActor.User(id));
        var created = await users.CreateFromProviderAsync(
            new NewUser(identity.TrustedEmail!, CleanName(identity.FirstName), CleanName(identity.LastName), Id: id));
        if (created.Succeeded || created.Code == UserAdminService.EmailTaken.Code)
            return null;

        // An address that no account here can have.
        return new ExternalSignIn(null, AuditReasons.NoAccount);
    }

    /// <summary>
    /// Links an administrator's own account, from their account page, where they typed their password: any account of the connection's
    /// provider, whatever its address. Tells them by email. Their sessions go on, as when they add a passkey.
    /// </summary>
    /// <param name="stamp">
    /// The security stamp of the session that they typed the password in, as the request that ends the linking carries it. A stamp changed
    /// since, by a reset or a disable, links nothing.
    /// </param>
    public async Task<ExternalLoginAddition> LinkOwnAsync(User user, ConnectionDetails connection, string subject, string stamp)
    {
        ArgumentNullException.ThrowIfNull(user);
        ArgumentNullException.ThrowIfNull(connection);
        ArgumentException.ThrowIfNullOrEmpty(subject);

        var now = timeProvider.GetUtcNow();
        var outcome = await locks.RunLockedAsync(user, async () =>
        {
            if (IsStale(user, stamp) || !user.IsAdministrator)
                return ExternalLoginAddition.Stale;
            if (!await logins.AddAsync(NewLogin(user, connection, subject, now, usedAt: null)))
                return ExternalLoginAddition.AlreadyLinked;

            user.HasExternalLogin = true;
            Saved(await userManager.UpdateAsync(user));
            return ExternalLoginAddition.Added;
        });
        if (outcome is ExternalLoginAddition.Added)
            await TellAndRecordAddedAsync(user, connection, tell: true, now, passwordRemoved: false);
        return outcome;
    }

    /// <summary>
    /// The user removes one of their own links: every session but <paramref name="keptSessionId"/> ends, with their grants and tokens,
    /// since one may have been opened through it. False when it's gone already, or the user changed since the caller read them.
    /// </summary>
    public async Task<bool> RemoveOwnAsync(User user, Guid loginId, Guid keptSessionId)
    {
        ArgumentNullException.ThrowIfNull(user);

        var stamp = user.SecurityStamp;
        var removed = await locks.RunLockedAsync(user, async () => IsStale(user, stamp) ? null : await RemoveLockedAsync(user, loginId));
        if (removed is not { } connectionId)
            return false;

        await sessions.EndOthersAsync(user, keptSessionId, SessionEndCauses.ExternalLoginRemoved);
        await RecordRemovedAsync(user, connectionId);
        return true;
    }

    /// <summary>
    /// An administrator removes a user's link: all of the user's sessions end, with their grants and tokens. The connection may link
    /// them again by their address. False when it's gone already.
    /// </summary>
    public async Task<bool> RemoveAsync(User user, Guid loginId)
    {
        ArgumentNullException.ThrowIfNull(user);

        if (await locks.RunLockedAsync(user, () => RemoveLockedAsync(user, loginId)) is not { } connectionId)
            return false;

        await sessions.EndAllAsync(user, SessionEndCauses.ExternalLoginRemoved, CancellationToken.None);
        await RecordRemovedAsync(user, connectionId);
        return true;
    }

    // Under the user's lock. The stamp in the same save: a sign-in through the link that waits for its session gets none.
    private async Task<Guid?> RemoveLockedAsync(User user, Guid loginId)
    {
        if (await logins.RemoveAsync(user.Id, loginId) is not { } connectionId)
            return null;

        user.HasExternalLogin = await logins.CountAsync(user.Id) > 0;
        Saved(await userManager.UpdateSecurityStampAsync(user));
        return connectionId;
    }

    private static ExternalLogin NewLogin(User user, ConnectionDetails connection, string subject, DateTimeOffset now, DateTimeOffset? usedAt) =>
        new() { ConnectionId = connection.Id, UserId = user.Id, Subject = subject, CreatedAt = now, LastUsedAt = usedAt };

    // The link is stored: a caller that hangs up doesn't skip the notice or the event.
    private async Task TellAndRecordAddedAsync(User user, ConnectionDetails connection, bool tell, DateTimeOffset addedAt, bool passwordRemoved)
    {
        var data = DataFor(connection.Id);
        data["notice"] = tell
            ? await AccountNotice.SendAsync(
                emailSender, emailComposer, logger, EmailMessages.ExternalLoginAdded, user, user.Email, user.EmailConfirmed, addedAt)
            : AccountNotice.None;
        if (passwordRemoved)
            data["password_removed"] = "true";
        await audit.RecordAsync(new AuditRecord(AuditActions.UserExternalLoginAdded, AuditSubject.User(user.Id), Data: data));
    }

    private Task RecordRemovedAsync(User user, Guid connectionId) =>
        audit.RecordAsync(new AuditRecord(AuditActions.UserExternalLoginRemoved, AuditSubject.User(user.Id), Data: DataFor(connectionId)));

    private Task RecordVerifiedAsync(User user, ConnectionDetails connection) =>
        audit.RecordAsync(new AuditRecord(AuditActions.UserEmailVerified, AuditSubject.User(user.Id), Data: DataFor(connection.Id)));

    private static Dictionary<string, string> DataFor(Guid connectionId) => new() { [ConnectionIdData] = connectionId.ToString() };

    /// <summary>The member of events' data that names the connection.</summary>
    public const string ConnectionIdData = "connection_id";

    private bool IsAddressOf(User user, string? email) =>
        email is not null && string.Equals(userManager.NormalizeEmail(email), user.NormalizedEmail, StringComparison.Ordinal);

    // As the provider writes it, cut to what an account here may have.
    private static string CleanName(string? name)
    {
        var trimmed = new string((name ?? string.Empty).Where(character => !char.IsControl(character)).ToArray()).Trim();
        if (trimmed.Length <= UserAdminService.MaxNameLength)
            return trimmed;
        // Never half of a character that takes two.
        var length = char.IsHighSurrogate(trimmed[UserAdminService.MaxNameLength - 1]) ? UserAdminService.MaxNameLength - 1 : UserAdminService.MaxNameLength;
        return trimmed[..length].Trim();
    }

    // As AuthenticatorService's: under the lock, the user carries values that what let the request in doesn't vouch for.
    private static bool IsStale(User user, string? stamp) =>
        user.DisabledAt is not null || !string.Equals(user.SecurityStamp, stamp, StringComparison.Ordinal);

    private static void Saved(IdentityResult result)
    {
        if (!result.Succeeded)
            throw new InvalidOperationException(
                "The user's external login could not be saved: " + string.Join(", ", result.Errors.Select(error => error.Code)));
    }

    private sealed record Link(
        bool Added, string? Refusal = null, bool Unproven = false, bool CouldSignIn = false, bool PasswordRemoved = false, bool AppRemoved = false,
        IReadOnlyList<Guid>? PasskeysRemoved = null, IReadOnlyList<Guid>? LinksRemoved = null)
    {
        /// <summary>Nothing was done, and what was read no longer holds: look again.</summary>
        public static Link Again { get; } = new(Added: false);

        public IReadOnlyList<Guid> PasskeysRemoved { get; } = PasskeysRemoved ?? [];

        /// <summary>The connections of the user's other links.</summary>
        public IReadOnlyList<Guid> LinksRemoved { get; } = LinksRemoved ?? [];

        public static Link Refused(string reason) => new(Added: false, reason);
    }
}
