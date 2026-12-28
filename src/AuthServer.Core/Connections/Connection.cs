using AuthServer.Core.Tenancy;

namespace AuthServer.Core.Connections;

/// <summary>Which kind of identity provider a connection reaches: what its answers can be trusted for differs (ADR-0030).</summary>
public enum ConnectionKind
{
    /// <summary>One Microsoft Entra ID directory.</summary>
    Entra,

    /// <summary>Google Workspace.</summary>
    Google,

    /// <summary>Any other OpenID Connect provider.</summary>
    Oidc,
}

/// <summary>
/// A tenant's link to an identity provider of its own (ADR-0030): it signs in the tenant's users whose address is in one of its
/// domains, or who are already linked to it. <see cref="ConnectionService"/> makes and changes them. The client secret isn't here: the
/// store keeps it protected, and gives it to the sign-in alone (<see cref="IConnectionStore.FindSecretAsync"/>).
/// </summary>
public sealed class Connection : ITenantOwned
{
    public Guid Id { get; set; } = Guid.CreateVersion7();

    public Guid TenantId { get; set; }

    /// <summary>Fixed, as <see cref="Issuer"/> is: the links would otherwise point to other people.</summary>
    public ConnectionKind Kind { get; set; }

    /// <summary>On the sign-in page's button.</summary>
    public string Name { get; set; } = string.Empty;

    public string Issuer { get; set; } = string.Empty;

    public string ClientId { get; set; } = string.Empty;

    /// <summary>The client secret, protected with Data Protection under a purpose that names the tenant and the connection.</summary>
    public string ProtectedSecret { get; set; } = string.Empty;

    /// <summary>Whether someone without an account gets one at their first sign-in.</summary>
    public bool CreateUsers { get; set; }

    /// <summary>Whether users of its domains, administrators apart, can sign in only this way. It counts only while the connection is enabled.</summary>
    public bool Required { get; set; }

    /// <summary>Whether a second factor that the provider states counts here.</summary>
    public bool TrustsSecondFactor { get; set; }

    /// <summary>Whether it signs anyone in. Disabled: its button goes, and its answers are refused.</summary>
    public bool Enabled { get; set; }

    public DateTimeOffset CreatedAt { get; set; }

    public DateTimeOffset UpdatedAt { get; set; }

    /// <summary>The email domains the provider answers for.</summary>
    public List<ConnectionDomain> Domains { get; set; } = [];

    /// <summary>Everything but its secret, for whoever asks its store.</summary>
    public ConnectionDetails ToDetails() => new(
        Id, Kind, Name, Issuer, ClientId, [.. Domains.Select(domain => domain.Domain).Order(StringComparer.Ordinal)], CreateUsers, Required,
        TrustsSecondFactor, Enabled, CreatedAt, UpdatedAt);
}

/// <summary>An email domain of a connection, as <see cref="EmailDomain"/> writes it. One connection of the tenant has it.</summary>
public sealed class ConnectionDomain : ITenantOwned
{
    public Guid Id { get; set; } = Guid.CreateVersion7();

    public Guid TenantId { get; set; }

    public Guid ConnectionId { get; set; }

    public string Domain { get; set; } = string.Empty;
}

/// <summary>
/// The link between a user and their account at a connection's provider (ADR-0030). A table of AuthServer's own: the key of Identity's
/// is unique for the whole server. <see cref="ExternalLoginService"/> makes and removes them.
/// </summary>
public sealed class ExternalLogin : ITenantOwned
{
    /// <summary>AuthServer's own id, for URLs.</summary>
    public Guid Id { get; set; } = Guid.CreateVersion7();

    public Guid TenantId { get; set; }

    public Guid ConnectionId { get; set; }

    public Guid UserId { get; set; }

    /// <summary>The provider's id for the person: Entra's <c>oid</c>, else <c>sub</c>. Never in a log, an event or a URL.</summary>
    public string Subject { get; set; } = string.Empty;

    public DateTimeOffset CreatedAt { get; set; }

    /// <summary>When it last signed the user in.</summary>
    public DateTimeOffset? LastUsedAt { get; set; }
}

/// <summary>A connection as everything but its store sees it: without its secret.</summary>
public sealed record ConnectionDetails(
    Guid Id,
    ConnectionKind Kind,
    string Name,
    string Issuer,
    string ClientId,
    IReadOnlyList<string> Domains,
    bool CreateUsers,
    bool Required,
    bool TrustsSecondFactor,
    bool Enabled,
    DateTimeOffset CreatedAt,
    DateTimeOffset UpdatedAt)
{
    /// <summary>Whether the provider answers for <paramref name="email"/>: its domain is exactly one of the connection's.</summary>
    public bool Serves(string? email) => EmailDomain.Of(email) is { } domain && Domains.Contains(domain, StringComparer.Ordinal);
}

/// <summary>A user's link as their account page and the console show it: never the provider's id for them.</summary>
public sealed record ExternalLoginSummary(Guid Id, Guid ConnectionId, string ConnectionName, DateTimeOffset CreatedAt, DateTimeOffset? LastUsedAt);

/// <summary>The current tenant's connections.</summary>
public interface IConnectionStore
{
    /// <summary>All of them, by name.</summary>
    Task<IReadOnlyList<ConnectionDetails>> ListAsync(CancellationToken cancellationToken = default);

    Task<ConnectionDetails?> FindAsync(Guid id, CancellationToken cancellationToken = default);

    /// <summary>
    /// The connection's client secret, for a sign-in; null when there's no such connection, or when the keys that protected the secret
    /// are gone (logged): then it must be typed again.
    /// </summary>
    Task<string?> FindSecretAsync(Guid id, CancellationToken cancellationToken = default);

    /// <summary>The enabled connection that has <paramref name="domain"/> and is the only way in for its domains. Null when there's none.</summary>
    Task<Guid?> FindRequiredForAsync(string domain, CancellationToken cancellationToken = default);

    /// <summary>
    /// Stores a new connection with its domains, unless the tenant has <paramref name="most"/> already. The secret is protected here.
    /// </summary>
    Task<ConnectionSave> AddAsync(Connection connection, string secret, int most, CancellationToken cancellationToken = default);

    /// <summary>
    /// Runs <paramref name="change"/> on the connection as stored now, while holding its row, and saves it if it returns true. A null
    /// <paramref name="secret"/> keeps the stored one. It may run more than once.
    /// </summary>
    Task<ConnectionSave> ChangeAsync(Guid id, Func<Connection, bool> change, string? secret, CancellationToken cancellationToken = default);

    /// <summary>
    /// Deletes the connection with its links, whose users stay, and says how many links there were; null when there's no such connection.
    /// </summary>
    Task<int?> DeleteAsync(Guid id, CancellationToken cancellationToken = default);
}

/// <summary>How saving a connection went.</summary>
public enum ConnectionSave
{
    Saved,

    NotFound,

    /// <summary>Another connection of the tenant has one of the domains.</summary>
    DomainTaken,

    /// <summary>The tenant has as many connections as it may.</summary>
    TooMany,
}

/// <summary>The links of the current tenant's users. Changes join the transaction of <see cref="Users.IUserLockStore"/>.</summary>
public interface IExternalLoginStore
{
    /// <summary>The user's links, the oldest first.</summary>
    Task<IReadOnlyList<ExternalLoginSummary>> ListAsync(Guid userId, CancellationToken cancellationToken = default);

    /// <summary>The user linked to this account of the connection's provider; null when nobody is.</summary>
    Task<Guid?> FindUserIdAsync(Guid connectionId, string subject, CancellationToken cancellationToken = default);

    /// <summary>The provider's id for the user, when they are linked to the connection.</summary>
    Task<string?> FindSubjectAsync(Guid connectionId, Guid userId, CancellationToken cancellationToken = default);

    Task<int> CountAsync(Guid userId, CancellationToken cancellationToken = default);

    /// <summary>
    /// Stores a link. False, and nothing stored, when the account or the user already has one for this connection, or the connection is
    /// gone.
    /// </summary>
    Task<bool> AddAsync(ExternalLogin login, CancellationToken cancellationToken = default);

    Task TouchAsync(Guid connectionId, string subject, DateTimeOffset usedAt, CancellationToken cancellationToken = default);

    /// <summary>Deletes one of the user's links, and gives its connection; null when they have no such link.</summary>
    Task<Guid?> RemoveAsync(Guid userId, Guid id, CancellationToken cancellationToken = default);

    /// <summary>Deletes the user's links but <paramref name="keptId"/>, and gives their connections.</summary>
    Task<IReadOnlyList<Guid>> RemoveOthersAsync(Guid userId, Guid keptId, CancellationToken cancellationToken = default);
}
