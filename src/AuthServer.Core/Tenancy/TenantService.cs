using System.Text.RegularExpressions;
using AuthServer.Core.Audit;
using AuthServer.Core.Theming;

namespace AuthServer.Core.Tenancy;

/// <summary>
/// Creates and edits tenants. Only the system tenant's administrators (the operators) may use it, and only in that tenant, where the
/// changes' audit events go (ADR-0006).
/// </summary>
public sealed partial class TenantService(
    ITenantStore tenants, ITenantContext tenantContext, ThemeCatalog themes, AuditService audit, TimeProvider timeProvider)
{
    public const int MaxDisplayNameLength = 200;
    public const int DefaultPageSize = 50;
    public const int MaxPageSize = 200;

    public static readonly AdminError NotFound = new("tenant.not_found", "No tenant has this id.");
    private const string UnknownTheme = "The server has no theme with this name (AuthServer:Themes).";

    public static readonly AdminError SlugTaken = new("tenant.slug_taken", "A tenant with this slug already exists.");

    public Task<IReadOnlyList<Tenant>> ListAsync(CancellationToken cancellationToken = default) => tenants.ListAsync(cancellationToken);

    /// <summary>Tenants by id (version 7, so creation order), <paramref name="limit"/> at a time.</summary>
    public async Task<TenantPage> ListPageAsync(Guid? cursor, int limit, CancellationToken cancellationToken = default)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(limit, 1);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(limit, MaxPageSize);

        var found = await tenants.ListPageAsync(cursor, limit + 1, cancellationToken);
        var more = found.Count > limit;
        IReadOnlyList<Tenant> items = more ? [.. found.Take(limit)] : found;
        return new TenantPage(items, more ? items[^1].Id : null);
    }

    public Task<Tenant?> FindAsync(Guid id, CancellationToken cancellationToken = default) => tenants.FindAsync(id, cancellationToken);

    public async Task<AdminResult<Tenant>> CreateAsync(TenantInput input, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(input);
        RequireOperatorsTenant();

        var slug = input.Slug.Trim();
        var errors = Validate(slug, input.DisplayName);
        if (!Enum.IsDefined(input.SignUp))
            errors.Add("Unknown sign-up mode.");
        var theme = ThemeName(input.Theme);
        if (theme is not null && !themes.Has(theme))
            errors.Add(UnknownTheme);

        if (errors.Count > 0)
            return AdminResult<Tenant>.Failure(errors);

        if (await tenants.FindBySlugAsync(slug, cancellationToken) is not null)
            return AdminResult<Tenant>.Failure(SlugTaken);

        var tenant = new Tenant
        {
            Slug = slug,
            DisplayName = input.DisplayName.Trim(),
            SignUp = input.SignUp,
            Theme = theme,
            CreatedAt = timeProvider.GetUtcNow(),
        };
        await tenants.AddAsync(tenant, cancellationToken);

        // In the operators' tenant, where the operator acts; the new tenant's own events start with its first administrator.
        await audit.RecordAsync(new AuditRecord(AuditActions.TenantCreated, AuditSubject.Tenant(tenant.Id)));
        return AdminResult<Tenant>.Success(tenant);
    }

    public async Task<AdminResult> UpdateAsync(Guid id, TenantUpdate update, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(update);
        RequireOperatorsTenant();

        var tenant = await tenants.FindAsync(id, cancellationToken);
        if (tenant is null)
            return AdminResult.Failure(NotFound);

        var errors = ValidateDisplayName(update.DisplayName);
        if (!Enum.IsDefined(update.SignUp))
            errors.Add("Unknown sign-up mode.");
        if (!Enum.IsDefined(update.Status))
            errors.Add("Unknown status.");
        if (tenant.IsSystem && (update.Status != TenantStatus.Active || update.SignUp != SignUpMode.Closed))
            errors.Add("The operators' tenant can't be suspended or opened to sign-up.");
        // A theme that the server no longer defines stays until someone picks another: it mustn't hold up any other change (ADR-0037).
        var theme = ThemeName(update.Theme);
        if (theme is not null && theme != tenant.Theme && !themes.Has(theme))
            errors.Add(UnknownTheme);

        if (errors.Count > 0)
            return AdminResult.Failure(errors);

        var data = new Dictionary<string, string> { ["status"] = update.Status.ToString().ToLowerInvariant() };
        // Empty when this change takes the theme away: without it, the event would look like any other change.
        if ((theme ?? tenant.Theme) is not null)
            data["theme"] = theme ?? string.Empty;

        tenant.DisplayName = update.DisplayName.Trim();
        tenant.SignUp = update.SignUp;
        tenant.Status = update.Status;
        tenant.Theme = theme;
        await tenants.UpdateAsync(tenant, cancellationToken);
        await audit.RecordAsync(new AuditRecord(AuditActions.TenantUpdated, AuditSubject.Tenant(tenant.Id), Data: data));
        return AdminResult.Success();
    }

    /// <summary>Returns the operators' tenant, creating it the first time the server starts.</summary>
    public async Task<Tenant> EnsureSystemTenantAsync(CancellationToken cancellationToken = default)
    {
        var system = await tenants.FindBySlugAsync(Tenant.SystemSlug, cancellationToken);
        if (system is not null)
            return system;

        system = new Tenant { Slug = Tenant.SystemSlug, DisplayName = "Operators", CreatedAt = timeProvider.GetUtcNow() };
        await tenants.AddAsync(system, cancellationToken);
        return system;
    }

    // Checked before anything changes: outside the operators' tenant, the change would happen and its event fail to be written.
    private void RequireOperatorsTenant()
    {
        if (tenantContext.Current?.IsSystem != true)
            throw new InvalidOperationException(
                "Tenants are created and changed in the operators' tenant, where their audit events go: use it as the current tenant first.");
    }

    // An empty choice, as a form posts it, is none.
    private static string? ThemeName(string? theme) => string.IsNullOrWhiteSpace(theme) ? null : theme.Trim();

    /// <summary>Whether a tenant could have this slug.</summary>
    public static bool IsSlug(string? slug) => slug is not null && SlugFormat().IsMatch(slug);

    internal static List<string> Validate(string slug, string displayName)
    {
        var errors = ValidateDisplayName(displayName);

        if (!SlugFormat().IsMatch(slug))
            errors.Add("A slug has 2 to 63 characters: lowercase letters, digits, and hyphens inside.");
        else if (slug == Tenant.SystemSlug)
            errors.Add($"'{Tenant.SystemSlug}' is reserved for the operators' tenant.");

        return errors;
    }

    private static List<string> ValidateDisplayName(string displayName)
    {
        var errors = new List<string>();
        var trimmed = displayName.Trim();

        if (trimmed.Length == 0)
            errors.Add("A display name is required.");
        else if (trimmed.Length > MaxDisplayNameLength)
            errors.Add($"A display name has at most {MaxDisplayNameLength} characters.");

        return errors;
    }

    [GeneratedRegex("^[a-z0-9][a-z0-9-]{0,61}[a-z0-9]$")]
    private static partial Regex SlugFormat();
}
