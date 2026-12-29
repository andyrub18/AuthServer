using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using AuthServer.Core.Audit;
using AuthServer.Core.Tenancy;
using Microsoft.Extensions.Options;

namespace AuthServer.Core.Connections;

/// <param name="Name">On the sign-in page's button.</param>
/// <param name="DirectoryId">Entra ID's directory (tenant) id, for that kind alone.</param>
/// <param name="ClientId">For OpenID Connect alone, as the secret.</param>
/// <param name="Issuer">
/// The provider's address for <see cref="ConnectionKind.Oidc"/>, its entity id for <see cref="ConnectionKind.Saml"/>; for no other kind.
/// </param>
/// <param name="SignInUrl">Where a browser is sent, for <see cref="ConnectionKind.Saml"/> alone.</param>
/// <param name="Certificates">
/// Each as PEM or base64 (<see cref="ProviderCertificate"/>): what a SAML provider signs with, or the authorities of a directory's server,
/// which can be none.
/// </param>
/// <param name="SubjectAttribute">For <see cref="ConnectionKind.Saml"/> alone: the attribute that says who the user is; null when the NameID does.</param>
/// <param name="Ldap">For <see cref="ConnectionKind.Ldap"/> alone.</param>
public sealed record ConnectionInput(
    ConnectionKind Kind,
    string Name,
    string? ClientId,
    string? ClientSecret,
    IReadOnlyList<string> Domains,
    string? DirectoryId = null,
    string? Issuer = null,
    bool CreateUsers = false,
    bool Required = false,
    bool TrustsSecondFactor = false,
    bool Enabled = true,
    string? SignInUrl = null,
    IReadOnlyList<string>? Certificates = null,
    string? SubjectAttribute = null,
    LdapInput? Ldap = null)
{
    /// <summary>Without the secret: a record's own text would hold it.</summary>
    public override string ToString() => $"{nameof(ConnectionInput)} {{ Kind = {Kind} }}";
}

/// <summary>What to change on a connection. A null member stays as it is. The kind, the issuer and the subject attribute never change.</summary>
/// <param name="SignInUrl">For <see cref="ConnectionKind.Saml"/> alone.</param>
/// <param name="Certificates">Replaced whole. None puts a directory back to the authorities that the system trusts.</param>
/// <param name="ExpectedIssuer">
/// Changes nothing: whose settings these are, when the provider's own document gave them. They're refused for another provider's connection.
/// </param>
public sealed record ConnectionChanges(
    string? Name = null,
    string? ClientId = null,
    string? ClientSecret = null,
    IReadOnlyList<string>? Domains = null,
    bool? CreateUsers = null,
    bool? Required = null,
    bool? TrustsSecondFactor = null,
    bool? Enabled = null,
    string? SignInUrl = null,
    IReadOnlyList<string>? Certificates = null,
    string? ExpectedIssuer = null,
    LdapChanges? Ldap = null)
{
    /// <summary>Without the secret: a record's own text would hold it.</summary>
    public override string ToString() => nameof(ConnectionChanges);
}

/// <summary>A tenant's connections to its own identity providers (ADR-0030, ADR-0034, ADR-0035), for the console and the admin API.</summary>
public sealed class ConnectionService(
    IConnectionStore connections, ITenantContext tenants, IOptions<LdapSettings> ldapSettings, AuditService audit, TimeProvider timeProvider)
{
    public const int MaxNameLength = 60;
    public const int MaxClientIdLength = 200;
    public const int MaxSecretLength = 500;
    public const int MaxIssuerLength = 300;
    public const int MaxSignInUrlLength = 1000;
    public const int MaxSubjectAttributeLength = 200;
    public const int MaxBaseDnLength = 500;

    /// <summary>DNS's own limit.</summary>
    public const int MaxHostLength = 253;

    /// <summary>Two at once let a provider change its own: the new one is added first.</summary>
    public const int MaxCertificates = 5;

    /// <summary>Each one is a button on the sign-in page.</summary>
    public const int MaxPerTenant = 20;

    public const int MaxDomains = 100;

    public const string GoogleIssuer = "https://accounts.google.com";

    private const string EntraHost = "login.microsoftonline.com";

    private const string NotAllowed =
        "The server's operator hasn't allowed this directory for this tenant: AuthServer:Connections:Directories lists each one, with its port.";

    private const string AccountPasswordNeeded =
        "When the server or its certificates change, the service account's password must be typed again: it's sent there ('accountPassword' in the admin API).";

    /// <summary>The directory that every personal Microsoft account is in: as open as <c>common</c>.</summary>
    private static readonly Guid PersonalAccounts = new("9188040d-6c67-4c5b-b112-36a304b66dad");

    public static readonly AdminError Invalid = new("validation_failed", "The connection is not valid.");
    public static readonly AdminError NotFound = new("connection.not_found", "There is no such connection in this tenant.");
    public static readonly AdminError DomainTaken = new("connection.domain_taken", "Another connection has one of these domains.");
    public static readonly AdminError TooMany = new(
        "connection.too_many", string.Create(CultureInfo.InvariantCulture, $"A tenant has at most {MaxPerTenant} connections."));

    public Task<IReadOnlyList<ConnectionDetails>> ListAsync(CancellationToken cancellationToken = default) => connections.ListAsync(cancellationToken);

    /// <summary>The connections that sign users in now: what the sign-in page shows and routes to.</summary>
    public async Task<IReadOnlyList<ConnectionDetails>> ListEnabledAsync(CancellationToken cancellationToken = default) =>
        [.. (await connections.ListAsync(cancellationToken)).Where(connection => connection.Enabled)];

    public Task<ConnectionDetails?> FindAsync(Guid id, CancellationToken cancellationToken = default) => connections.FindAsync(id, cancellationToken);

    /// <summary>
    /// Whether <paramref name="user"/> can sign in only through a connection: one that is enabled says so for their address's domain.
    /// Never an administrator, or a broken connection would lock a tenant out (ADR-0030).
    /// </summary>
    public async Task<bool> IsOnlyWayInAsync(Users.User user, CancellationToken cancellationToken = default) =>
        await FindOnlyWayInAsync(user, cancellationToken) is not null;

    /// <summary>
    /// The connection that <see cref="IsOnlyWayInAsync"/> is about: another one's provider doesn't sign the user in either. Null when
    /// they have a choice.
    /// </summary>
    public async Task<Guid?> FindOnlyWayInAsync(Users.User user, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(user);
        return !user.IsAdministrator && EmailDomain.Of(user.Email) is { } domain
            ? await connections.FindRequiredForAsync(domain, cancellationToken)
            : null;
    }

    public async Task<AdminResult<ConnectionDetails>> CreateAsync(ConnectionInput input, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(input);

        if (Misplaced(input) is { } misplaced)
            return AdminResult<ConnectionDetails>.Failure(Invalid, [misplaced]);

        var issuer = IssuerOf(input, out var issuerError);
        var domains = Normalize(input.Domains, out var domainErrors);
        List<string> errors = [.. ValidateName(input.Name), .. domainErrors];
        List<string>? certificates = null;
        switch (input.Kind)
        {
            case ConnectionKind.Saml:
                errors.AddRange(ValidateSaml(input.SignInUrl ?? string.Empty, input.SubjectAttribute));
                certificates = ReadCertificates(input.Kind, input.Certificates ?? [], errors);
                break;
            case ConnectionKind.Ldap:
                var ldap = input.Ldap ?? new LdapInput(null, null, null, null, null);
                errors.AddRange(ValidateLdap(ldap));
                certificates = ReadCertificates(input.Kind, input.Certificates ?? [], errors);
                if (errors.Count == 0 && !ldapSettings.Value.Allows(tenants.Current, ldap.Host!.Trim(), ldap.Port))
                    errors.Add(NotAllowed);
                break;
            default:
                errors.AddRange(ValidateClient(input.ClientId ?? string.Empty, input.ClientSecret ?? string.Empty));
                break;
        }

        if (issuerError is not null)
            errors.Insert(0, issuerError);
        if (errors.Count > 0)
            return AdminResult<ConnectionDetails>.Failure(Invalid, errors);

        var now = timeProvider.GetUtcNow();
        var connection = new Connection
        {
            Kind = input.Kind,
            Name = input.Name.Trim(),
            Issuer = issuer,
            ClientId = (input.Ldap?.AccountName ?? input.ClientId)?.Trim(),
            SignInUrl = input.SignInUrl?.Trim(),
            Certificates = certificates is { Count: > 0 } ? certificates : null,
            SubjectAttribute = input.SubjectAttribute?.Trim(),
            Host = input.Ldap?.Host?.Trim(),
            Port = input.Ldap?.Port,
            BaseDn = input.Ldap?.BaseDn?.Trim(),
            DirectoryType = input.Ldap?.DirectoryType,
            MaxWrongPasswords = input.Ldap?.MaxWrongPasswords,
            CreateUsers = input.CreateUsers,
            Required = input.Required,
            TrustsSecondFactor = input.TrustsSecondFactor,
            Enabled = input.Enabled,
            CreatedAt = now,
            UpdatedAt = now,
        };
        connection.Domains.AddRange(domains.Select(domain => new ConnectionDomain { ConnectionId = connection.Id, Domain = domain }));

        // A directory's password is kept as typed: a space may be part of it.
        var secret = input.Ldap?.AccountPassword ?? input.ClientSecret?.Trim();
        if (Failure(await connections.AddAsync(connection, secret, MaxPerTenant, cancellationToken)) is { } error)
            return AdminResult<ConnectionDetails>.Failure(error);

        await audit.RecordAsync(new AuditRecord(AuditActions.ConnectionCreated, AuditSubject.Connection(connection.Id), Data: new Dictionary<string, string>
        {
            ["kind"] = KindCode(connection.Kind),
            ["enabled"] = Flag(connection.Enabled),
            ["create_users"] = Flag(connection.CreateUsers),
            ["required"] = Flag(connection.Required),
            ["trusts_second_factor"] = Flag(connection.TrustsSecondFactor),
        }));
        return AdminResult<ConnectionDetails>.Success(connection.ToDetails());
    }

    /// <summary>
    /// Changes a connection. It counts from the next sign-in: sessions already open go on, and so do the links. The event names the
    /// members that changed, and what each rule now is: never the secret.
    /// </summary>
    public async Task<AdminResult<ConnectionDetails>> UpdateAsync(Guid id, ConnectionChanges changes, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(changes);

        // The kind never changes, so it can be read before the row is held.
        if (await connections.FindAsync(id, cancellationToken) is not { } current)
            return AdminResult<ConnectionDetails>.Failure(NotFound);
        if (Misplaced(current, changes) is { } misplaced)
            return AdminResult<ConnectionDetails>.Failure(Invalid, [misplaced]);

        var domains = Normalize(changes.Domains, out var domainErrors);
        List<string> errors = [.. ValidateName(changes.Name ?? "-"), .. ValidateClient(changes.ClientId, changes.ClientSecret), .. domainErrors,
            .. ValidateSaml(changes.SignInUrl, subjectAttribute: null), .. ValidateLdap(changes.Ldap)];
        var certificates = changes.Certificates is null ? null : ReadCertificates(current.Kind, changes.Certificates, errors);
        if (errors.Count > 0)
            return AdminResult<ConnectionDetails>.Failure(Invalid, errors);

        var now = timeProvider.GetUtcNow();
        var data = new Dictionary<string, string>();
        ConnectionDetails? saved = null;
        string? refusal = null;
        var outcome = await connections.ChangeAsync(id, connection =>
        {
            data.Clear();
            refusal = ServerRefusal(connection, changes.Ldap, certificates);
            if (refusal is not null)
                return false;

            var fields = new List<string>();
            if (changes.Name?.Trim() is { } name && name != connection.Name)
            {
                connection.Name = name;
                fields.Add("name");
            }

            if (changes.ClientId?.Trim() is { } clientId && clientId != connection.ClientId)
            {
                connection.ClientId = clientId;
                fields.Add("client_id");
            }

            if (changes.ClientSecret is not null)
                fields.Add("client_secret");

            if (changes.Ldap is { } ldap)
            {
                if (NewServer(connection, ldap) is { } server)
                {
                    (connection.Host, connection.Port) = server;
                    fields.Add("server");
                }

                if (ldap.AccountName?.Trim() is { } account && account != connection.ClientId)
                {
                    connection.ClientId = account;
                    fields.Add("account_name");
                }

                if (ldap.AccountPassword is not null)
                    fields.Add("account_password");

                if (ldap.MaxWrongPasswords is { } most && most != connection.MaxWrongPasswords)
                {
                    connection.MaxWrongPasswords = most;
                    fields.Add("max_wrong_passwords");
                    data["max_wrong_passwords"] = most.ToString(CultureInfo.InvariantCulture);
                }
            }

            if (changes.SignInUrl?.Trim() is { } signInUrl && signInUrl != connection.SignInUrl)
            {
                connection.SignInUrl = signInUrl;
                fields.Add("sign_in_url");
            }

            if (AreNew(connection, certificates))
            {
                connection.Certificates = certificates.Count > 0 ? certificates : null;
                fields.Add("certificates");
            }

            if (changes.Domains is not null && !connection.Domains.Select(domain => domain.Domain).ToHashSet(StringComparer.Ordinal).SetEquals(domains))
            {
                // Those that stay keep their rows: a domain deleted and added again in one save would meet its own unique index.
                connection.Domains.RemoveAll(domain => !domains.Contains(domain.Domain, StringComparer.Ordinal));
                connection.Domains.AddRange(domains
                    .Where(domain => connection.Domains.TrueForAll(kept => kept.Domain != domain))
                    .Select(domain => new ConnectionDomain { ConnectionId = connection.Id, Domain = domain })
                    .ToList());
                fields.Add("domains");
            }

            connection.CreateUsers = Set("create_users", connection.CreateUsers, changes.CreateUsers);
            connection.Required = Set("required", connection.Required, changes.Required);
            connection.TrustsSecondFactor = Set("trusts_second_factor", connection.TrustsSecondFactor, changes.TrustsSecondFactor);
            connection.Enabled = Set("enabled", connection.Enabled, changes.Enabled);

            if (fields.Count > 0)
            {
                connection.UpdatedAt = now;
                data["fields"] = string.Join(' ', fields);
            }

            saved = connection.ToDetails();
            return fields.Count > 0;

            // An auditor must see when a protection was lifted: the rule's name and what it now is.
            bool Set(string field, bool current, bool? wanted)
            {
                if (wanted is not { } value || value == current)
                    return current;
                fields.Add(field);
                data[field] = Flag(value);
                return value;
            }
        }, changes.Ldap?.AccountPassword ?? changes.ClientSecret?.Trim(), cancellationToken);
        if (Failure(outcome) is { } error)
            return AdminResult<ConnectionDetails>.Failure(error);
        if (refusal is not null)
            return AdminResult<ConnectionDetails>.Failure(Invalid, [refusal]);

        if (data.Count > 0)
            await audit.RecordAsync(new AuditRecord(AuditActions.ConnectionUpdated, AuditSubject.Connection(id), Data: data));
        return AdminResult<ConnectionDetails>.Success(saved!);
    }

    /// <summary>
    /// Deletes a connection with its links. Its users stay, and their sessions go on: one who has no password sets one through "forgot
    /// password". Another connection to the same provider doesn't bring the links back.
    /// </summary>
    public async Task<AdminResult> DeleteAsync(Guid id, CancellationToken cancellationToken = default)
    {
        if (await connections.DeleteAsync(id, cancellationToken) is not { } links)
            return AdminResult.Failure(NotFound);

        await audit.RecordAsync(new AuditRecord(AuditActions.ConnectionDeleted, AuditSubject.Connection(id),
            Data: new Dictionary<string, string> { ["links"] = links.ToString(CultureInfo.InvariantCulture) }));
        return AdminResult.Success();
    }

    // Why the directory's server can't become what is asked. Null when it can, or stays as it is.
    private string? ServerRefusal(Connection connection, LdapChanges? ldap, List<string>? certificates)
    {
        if (connection.Kind is not ConnectionKind.Ldap)
            return null;

        // Only a new server is looked up: one that the operator took off the list can still be turned off.
        var server = NewServer(connection, ldap);
        if (server is (var host, var port) && !ldapSettings.Value.Allows(tenants.Current, host, port))
            return NotAllowed;

        // The stored password would go there at the next sign-in: only someone who knows it may send it elsewhere, or to whoever holds
        // another authority's certificate (ADR-0036).
        return ldap?.AccountPassword is null && (server is not null || AreNew(connection, certificates)) ? AccountPasswordNeeded : null;
    }

    // Null when it's the one that the connection has: a host's name is the same in capitals.
    private static (string Host, int Port)? NewServer(Connection connection, LdapChanges? ldap)
    {
        var (host, port) = (ldap?.Host?.Trim() ?? connection.Host!, ldap?.Port ?? connection.Port!.Value);
        return port == connection.Port && string.Equals(host, connection.Host, StringComparison.OrdinalIgnoreCase) ? null : (host, port);
    }

    private static bool AreNew(Connection connection, [NotNullWhen(true)] List<string>? certificates) =>
        certificates is not null && !certificates.ToHashSet(StringComparer.Ordinal).SetEquals(connection.Certificates ?? []);

    private static AdminError? Failure(ConnectionSave outcome) => outcome switch
    {
        ConnectionSave.Saved => null,
        ConnectionSave.NotFound => NotFound,
        ConnectionSave.DomainTaken => DomainTaken,
        ConnectionSave.TooMany => TooMany,
        _ => throw new ArgumentOutOfRangeException(nameof(outcome)),
    };

    /// <summary>The kind as the admin API and events name it.</summary>
    public static string KindCode(ConnectionKind kind) => kind switch
    {
        ConnectionKind.Entra => "entra",
        ConnectionKind.Google => "google",
        ConnectionKind.Oidc => "oidc",
        ConnectionKind.Saml => "saml",
        ConnectionKind.Ldap => "ldap",
        _ => throw new ArgumentOutOfRangeException(nameof(kind)),
    };

    private static string Flag(bool value) => value ? "true" : "false";

    // Each kind has settings of its own: another kind's are refused, never left out without a word.
    private static string? Misplaced(ConnectionInput input) => Misplaced(
        input.Kind, input.ClientId ?? input.ClientSecret, input.SignInUrl ?? input.SubjectAttribute, input.Certificates, input.Ldap, input.TrustsSecondFactor);

    private static string? Misplaced(ConnectionDetails connection, ConnectionChanges changes) =>
        Misplaced(
            connection.Kind, changes.ClientId ?? changes.ClientSecret, changes.SignInUrl, changes.Certificates, changes.Ldap, changes.TrustsSecondFactor)
        ?? (changes.ExpectedIssuer is { } expected && expected != connection.Issuer
            ? "The metadata document is another provider's: its entity id isn't this connection's issuer."
            : null);

    private static string? Misplaced(
        ConnectionKind kind, string? client, string? saml, IReadOnlyList<string>? certificates, object? ldap, bool? trustsSecondFactor) => kind switch
        {
            ConnectionKind.Ldap when client is not null => "An LDAP connection has a service account, and no client id nor client secret.",
            ConnectionKind.Ldap when saml is not null => "Only a SAML connection has a sign-in address and a subject attribute.",
            ConnectionKind.Ldap when trustsSecondFactor is true => "LDAP never says that a second factor was asked for: there is none to trust.",
            not ConnectionKind.Ldap when ldap is not null => "Only an LDAP connection has a directory's server, account and base.",
            ConnectionKind.Saml when client is not null => "A SAML connection has no client id and no client secret.",
            ConnectionKind.Ldap or ConnectionKind.Saml => null,
            _ when saml is not null => "Only a SAML connection has a sign-in address and a subject attribute.",
            _ when certificates is not null => "Only a SAML or an LDAP connection has certificates.",
            _ => null,
        };

    // One issuer for each kind, so that nobody can type one that takes anyone's account. A directory has none.
    internal static string? IssuerOf(ConnectionInput input, out string? error)
    {
        error = input.Kind switch
        {
            ConnectionKind.Oidc or ConnectionKind.Saml or ConnectionKind.Ldap when input.DirectoryId is not null => "Only an Entra ID connection has a directory id.",
            ConnectionKind.Entra or ConnectionKind.Google or ConnectionKind.Ldap when input.Issuer is not null => "Only a generic or a SAML connection has an issuer of its own.",
            ConnectionKind.Google when input.DirectoryId is not null => "Only an Entra ID connection has a directory id.",
            ConnectionKind.Entra when !Guid.TryParse(input.DirectoryId?.Trim(), out var id) || id == Guid.Empty =>
                "The directory (tenant) id is the GUID that the Entra admin center shows, not a name or 'common'.",
            ConnectionKind.Entra when Guid.Parse(input.DirectoryId!.Trim()) == PersonalAccounts =>
                "This directory is the one of personal Microsoft accounts: anyone can have one.",
            ConnectionKind.Oidc => IssuerError(input.Issuer?.Trim()),
            // A name, never called: some aren't addresses, and an AD FS's starts with "http:".
            ConnectionKind.Saml when Problem(input.Issuer, MaxIssuerLength) is { } problem => $"The issuer (the provider's entity id) {problem}",
            _ => null,
        };
        if (error is not null)
            return null;

        return input.Kind switch
        {
            ConnectionKind.Entra => $"https://{EntraHost}/{Guid.Parse(input.DirectoryId!.Trim()):D}/v2.0",
            ConnectionKind.Google => GoogleIssuer,
            _ => input.Issuer?.Trim(),
        };
    }

    private static string? IssuerError(string? issuer)
    {
        if (string.IsNullOrEmpty(issuer))
            return "The issuer is required: the provider's https address, as its discovery document writes it.";
        if (issuer.Length > MaxIssuerLength)
            return string.Create(CultureInfo.InvariantCulture, $"The issuer is at most {MaxIssuerLength} characters long.");
        if (!Uri.TryCreate(issuer, UriKind.Absolute, out var uri) || uri.Scheme != Uri.UriSchemeHttps || uri.UserInfo.Length > 0
            || issuer.Contains('?', StringComparison.Ordinal) || issuer.Contains('#', StringComparison.Ordinal))
            return "The issuer is an https address, without a user name, a query or a fragment.";

        // Their own kinds check what these two really say of an address.
        if (string.Equals(uri.IdnHost, new Uri(GoogleIssuer).Host, StringComparison.OrdinalIgnoreCase))
            return "Choose Google for this provider: a generic connection would take any Google account's address.";
        return string.Equals(uri.IdnHost, EntraHost, StringComparison.OrdinalIgnoreCase)
            ? "Choose Entra ID for this provider, with the directory's id."
            : null;
    }

    private static IEnumerable<string> ValidateName(string? name)
    {
        if (Problem(name, MaxNameLength) is { } problem)
            yield return $"The name {problem}";
    }

    // Null for what isn't there to check.
    private static IEnumerable<string> ValidateClient(string? clientId, string? clientSecret)
    {
        if (clientId is not null && Problem(clientId, MaxClientIdLength) is { } idProblem)
            yield return $"The client id {idProblem}";
        if (clientSecret is not null && Problem(clientSecret, MaxSecretLength) is { } secretProblem)
            yield return $"The client secret {secretProblem}";
    }

    private static IEnumerable<string> ValidateSaml(string? signInUrl, string? subjectAttribute)
    {
        if (signInUrl is not null)
        {
            if (Problem(signInUrl, MaxSignInUrlLength) is { } urlProblem)
                yield return $"The sign-in address {urlProblem}";
            else if (!Uri.TryCreate(signInUrl.Trim(), UriKind.Absolute, out var uri) || uri.Scheme != Uri.UriSchemeHttps || uri.UserInfo.Length > 0
                || signInUrl.Contains('#', StringComparison.Ordinal))
                yield return "The sign-in address is an https address, without a user name or a fragment.";
        }

        if (subjectAttribute is not null && Problem(subjectAttribute, MaxSubjectAttributeLength) is { } attributeProblem)
            yield return $"The subject attribute {attributeProblem}";
    }

    private static IEnumerable<string> ValidateLdap(LdapInput ldap)
    {
        foreach (var error in ValidateLdap(new LdapChanges(
            ldap.Host ?? string.Empty, ldap.Port, ldap.AccountName ?? string.Empty, ldap.AccountPassword ?? string.Empty, ldap.MaxWrongPasswords)))
            yield return error;

        if (Problem(ldap.BaseDn, MaxBaseDnLength) is { } baseProblem)
            yield return $"The base {baseProblem}";
        else if (!ldap.BaseDn!.Contains('=', StringComparison.Ordinal))
            yield return "The base is where people are in the directory, such as 'ou=staff,dc=contoso,dc=com'.";
        if (ldap.DirectoryType is not { } type || !Enum.IsDefined(type))
            yield return "The directory's type is required: Active Directory, or another.";
    }

    // Null for what isn't there to check.
    private static IEnumerable<string> ValidateLdap(LdapChanges? ldap)
    {
        if (ldap is null)
            yield break;

        if (ldap.Host is not null && (ldap.Host.Trim() is not { Length: > 0 and <= MaxHostLength } host || Uri.CheckHostName(host) is UriHostNameType.Unknown))
            yield return "The server is a host name, such as 'dc1.contoso.com', without 'ldaps://' and without its port.";
        if (ldap.Port is < 1 or > 65535)
            yield return "The port is from 1 to 65535.";
        if (ldap.AccountName is not null && Problem(ldap.AccountName, MaxClientIdLength) is { } nameProblem)
            yield return $"The service account's name {nameProblem}";
        if (ldap.AccountPassword is not null && Problem(ldap.AccountPassword, MaxSecretLength) is { } passwordProblem)
            yield return $"The service account's password {passwordProblem}";
        if (ldap.MaxWrongPasswords is < 1 or > LdapSettings.MostWrongPasswords)
            yield return string.Create(CultureInfo.InvariantCulture, $"The number of wrong passwords is from 1 to {LdapSettings.MostWrongPasswords}.");
    }

    // As stored: each once, in the order given.
    private static List<string> ReadCertificates(ConnectionKind kind, IReadOnlyList<string> typed, List<string> errors)
    {
        var certificates = new List<string>();
        foreach (var text in typed)
        {
            certificates.AddRange(ProviderCertificate.Read(text, out var error, isAuthority: kind is ConnectionKind.Ldap).Select(certificate => certificate.Data));
            if (error is not null && !errors.Contains(error))
                errors.Add(error);
        }

        certificates = [.. certificates.Distinct(StringComparer.Ordinal)];
        if (typed.Count == 0 && kind is ConnectionKind.Saml)
            errors.Add("At least one certificate is required: the provider's answers are signed with it.");
        if (certificates.Count > MaxCertificates)
            errors.Add(string.Create(CultureInfo.InvariantCulture, $"A connection has at most {MaxCertificates} certificates."));
        return certificates;
    }

    private static string? Problem(string? value, int most) => value?.Trim() switch
    {
        null or "" => "is required.",
        { Length: var length } when length > most => string.Create(CultureInfo.InvariantCulture, $"is at most {most} characters long."),
        var typed when typed.Any(char.IsControl) => "has characters that aren't allowed.",
        _ => null,
    };

    private static List<string> Normalize(IReadOnlyList<string>? typed, out List<string> errors)
    {
        errors = [];
        if (typed is null)
            return [];

        var domains = typed.Select(EmailDomain.Normalize).ToList();
        if (domains.Count == 0)
            errors.Add("At least one email domain is required: the provider answers for its addresses.");
        else if (domains.Contains(null))
            errors.Add("An email domain looks like 'contoso.com': no '@', no address and no wildcard.");
        if (domains.Count > MaxDomains)
            errors.Add(string.Create(CultureInfo.InvariantCulture, $"A connection has at most {MaxDomains} domains."));
        return [.. domains.OfType<string>().Distinct(StringComparer.Ordinal)];
    }
}
