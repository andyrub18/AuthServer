using System.Globalization;
using AuthServer.Core.Tenancy;

namespace AuthServer.Core.Connections;

/// <summary>Which directory an LDAP connection reaches (ADR-0035). It says which attribute is a person's lasting id.</summary>
public enum LdapDirectoryType
{
    /// <summary>Active Directory: <c>objectGUID</c>.</summary>
    ActiveDirectory,

    /// <summary>Any other: <c>entryUUID</c> (RFC 4530).</summary>
    Other,
}

/// <summary>What an LDAP connection has and the other kinds don't (ADR-0035). Its service account's name is the client id's column.</summary>
/// <param name="BaseDn">Where people are searched. Fixed, as <paramref name="DirectoryType"/> is: the links would otherwise point to other people.</param>
/// <param name="MaxWrongPasswords">How many wrong passwords go to the directory for one person, or for the service account, before AuthServer stops.</param>
public sealed record LdapServer(string Host, int Port, string BaseDn, LdapDirectoryType DirectoryType, int MaxWrongPasswords);

/// <summary>An LDAP connection's own settings, as typed. The certificates are <see cref="ConnectionInput.Certificates"/>: its authorities, or none.</summary>
/// <param name="AccountName">The account that searches, as the directory takes it: its full name (DN), or for Active Directory its user name too.</param>
public sealed record LdapInput(
    string? Host,
    string? AccountName,
    string? AccountPassword,
    string? BaseDn,
    LdapDirectoryType? DirectoryType,
    int Port = LdapSettings.DefaultPort,
    int MaxWrongPasswords = LdapSettings.DefaultMaxWrongPasswords)
{
    /// <summary>Without the password: a record's own text would hold it.</summary>
    public override string ToString() => nameof(LdapInput);
}

/// <summary>What to change on an LDAP connection. A null member stays as it is. The base and the directory's type never change.</summary>
public sealed record LdapChanges(
    string? Host = null, int? Port = null, string? AccountName = null, string? AccountPassword = null, int? MaxWrongPasswords = null)
{
    /// <summary>Without the password: a record's own text would hold it.</summary>
    public override string ToString() => nameof(LdapChanges);
}

/// <summary>A directory that the operator lets one tenant's connections call (ADR-0035).</summary>
/// <param name="Tenant">The tenant's slug.</param>
public sealed record AllowedDirectory(string Tenant, string Host, int Port)
{
    /// <summary>The host and the port in one, as the console offers it.</summary>
    public string Address => string.Create(CultureInfo.InvariantCulture, $"{Host}:{Port}");

    public bool Is(string host, int port) => Port == port && string.Equals(Host, host, StringComparison.OrdinalIgnoreCase);
}

/// <summary>The operator's settings for LDAP connections (ADR-0035). They come from the server's configuration, never from a tenant.</summary>
public sealed class LdapSettings
{
    /// <summary>LDAP over TLS.</summary>
    public const int DefaultPort = 636;

    public const int DefaultMaxWrongPasswords = 5;

    /// <summary>The most that a connection can ask for. A directory's own limit is usually 10.</summary>
    public const int MostWrongPasswords = 20;

    /// <summary>
    /// The only directories that the server calls. None at first: a directory is almost always at a private address, and a tenant's
    /// administrator must not choose which of the operator's the server reaches.
    /// </summary>
    public IReadOnlyCollection<AllowedDirectory> Allowed { get; set; } = [];

    public IReadOnlyList<AllowedDirectory> AllowedFor(CurrentTenant? tenant) =>
        [.. Allowed.Where(directory => string.Equals(directory.Tenant, tenant?.Slug, StringComparison.Ordinal))];

    /// <summary>Asked when a connection is made or its server changes, and again before each call: the operator may have changed the list.</summary>
    public bool Allows(CurrentTenant? tenant, string host, int port) => AllowedFor(tenant).Any(directory => directory.Is(host, port));
}

/// <summary>
/// The passwords sent to a directory for one person, or for the connection's service account, since the last right one (ADR-0035, ADR-0036).
/// The directory counts them too, and locks the account out of everything at its own number: AuthServer stops before.
/// </summary>
public sealed class DirectoryAttempt : ITenantOwned
{
    /// <summary>The <see cref="Subject"/> of the connection's service account: a person's is always a GUID.</summary>
    public const string ServiceAccount = "service-account";

    public Guid TenantId { get; set; }

    public Guid ConnectionId { get; set; }

    /// <summary>The directory's id for the person, or <see cref="ServiceAccount"/>. Never in a log, an event or a URL.</summary>
    public string Subject { get; set; } = string.Empty;

    /// <summary>Those that were wrong, and those that the directory hasn't answered yet.</summary>
    public int Count { get; set; }

    /// <summary>When the directory had the last one, at the latest.</summary>
    public DateTimeOffset LastAt { get; set; }
}

/// <summary>Counts the passwords that the current tenant's connections send to a directory (ADR-0035).</summary>
public interface IDirectoryAttemptStore
{
    /// <summary>
    /// The count of <paramref name="subject"/>, even one that ended; null when nothing counts. A service account's stays until its password is
    /// accepted or replaced: while there's one, that password is in doubt.
    /// </summary>
    Task<DirectoryAttempt?> FindAsync(Guid connectionId, string subject, CancellationToken cancellationToken = default);

    /// <summary>
    /// Counts one more password for <paramref name="subject"/>, before it's sent: of several at once, on any server of the installation, no
    /// more than <paramref name="most"/> get through. Forgets the people's counts that ended.
    /// </summary>
    /// <param name="lastAt">When the directory has it at the latest: its own count goes on from there.</param>
    /// <param name="endedAt">A count whose last attempt was at this time or before has ended.</param>
    /// <returns>How many it makes, this one included. Null, and nothing counted, when there were <paramref name="most"/> already.</returns>
    Task<int?> TakeAsync(
        Guid connectionId, string subject, int most, DateTimeOffset lastAt, DateTimeOffset endedAt, CancellationToken cancellationToken = default);

    /// <summary>
    /// Takes <paramref name="count"/> attempts back: this one, whose password the directory didn't check, or with the right password every one
    /// up to it. Those that began since stay.
    /// </summary>
    Task GiveBackAsync(Guid connectionId, string subject, int count, CancellationToken cancellationToken = default);
}
