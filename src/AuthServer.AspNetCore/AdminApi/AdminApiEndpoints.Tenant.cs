using AuthServer.Core.Email;
using AuthServer.Core.Tenancy;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.Logging;

namespace AuthServer.AspNetCore.AdminApi;

/// <summary>
/// The tenant's own settings, branding and email templates (ADR-0016), for its service clients: <c>admin.tenant.manage</c>, which
/// the admin API never grants. Apart from <c>/tenants</c>, the operators' tenants.
/// </summary>
internal static partial class AdminApiEndpoints
{
    private static void MapTenant(RouteGroupBuilder api)
    {
        var tenant = api.MapGroup("tenant").RequireAuthorization(AuthServerDefaults.AdminTenantManagePolicy);
        tenant.MapGet("", GetTenantSettingsAsync);
        tenant.MapPatch("", UpdateTenantSettingsAsync);
        tenant.MapPut("logo", SetLogoAsync);
        tenant.MapDelete("logo", RemoveLogoAsync);
        tenant.MapGet("email-templates", ListEmailTemplatesAsync);
        tenant.MapGet("email-templates/{message}/{language}", GetEmailTemplateAsync);
        tenant.MapPut("email-templates/{message}/{language}", SaveEmailTemplateAsync);
        tenant.MapDelete("email-templates/{message}/{language}", ResetEmailTemplateAsync);
    }

    private static async Task<IResult> GetTenantSettingsAsync([FromServices] TenantSettingsService settings, CancellationToken cancellationToken) =>
        AdminApiResults.Ok(TenantSettingsResponse.From(await settings.GetAsync(cancellationToken)));

    // A merge patch: null clears the accent color or the sender name, back to AuthServer's own, and a lifetime, back to the server's
    // setting. The languages are replaced whole.
    private static async Task<IResult> UpdateTenantSettingsAsync(
        HttpContext context, [FromServices] TenantSettingsService settings, CancellationToken cancellationToken)
    {
        var (body, problem) = await AdminApiResults.ReadAsync<TenantSettingsPatchRequest>(context.Request, cancellationToken);
        if (body is null)
            return problem!;

        var errors = new List<string>();
        if (body.Has(nameof(TenantSettingsPatchRequest.Languages)) && body.Languages is null)
            errors.Add("'languages' can't be cleared.");
        if (body.Has(nameof(TenantSettingsPatchRequest.DefaultLanguage)) && body.DefaultLanguage is null)
            errors.Add("'defaultLanguage' can't be cleared.");
        if (body.Has(nameof(TenantSettingsPatchRequest.Mfa)) && body.Mfa is null)
            errors.Add("'mfa' can't be cleared.");
        if (body.Has(nameof(TenantSettingsPatchRequest.PasswordMinLength)) && body.PasswordMinLength is null)
            errors.Add("'passwordMinLength' can't be cleared.");
        if (errors.Count > 0)
            return AdminApiResults.Invalid(errors);

        var result = await settings.UpdateAsync(
            new TenantSettingsChange(
                body.Languages,
                body.DefaultLanguage,
                body.Has(nameof(TenantSettingsPatchRequest.AccentColor)) ? body.AccentColor ?? string.Empty : null,
                body.Has(nameof(TenantSettingsPatchRequest.EmailSenderName)) ? body.EmailSenderName ?? string.Empty : null,
                body.Mfa,
                body.PasswordMinLength,
                body.ApplyTo),
            cancellationToken);
        if (!result.Succeeded)
            return AdminApiResults.Problem(StatusCodes.Status400BadRequest, result);

        AdminApiLog.TenantSettingsChanged(Logger(context), Caller(context));
        return AdminApiResults.Ok(TenantSettingsResponse.From(await settings.GetAsync(cancellationToken)));
    }

    // The image is the body, with its Content-Type. Read up to one byte past the limit, never more.
    private static async Task<IResult> SetLogoAsync(
        HttpContext context, [FromServices] TenantSettingsService settings, CancellationToken cancellationToken)
    {
        var content = await ReadAtMostAsync(context.Request.Body, Branding.MaxLogoBytes + 1, cancellationToken);
        var result = await settings.SetLogoAsync(context.Request.ContentType, content, cancellationToken);
        if (!result.Succeeded)
            return AdminApiResults.Problem(StatusCodes.Status400BadRequest, result);

        AdminApiLog.TenantSettingsChanged(Logger(context), Caller(context));
        return Results.NoContent();
    }

    private static async Task<IResult> RemoveLogoAsync(
        HttpContext context, [FromServices] TenantSettingsService settings, CancellationToken cancellationToken)
    {
        await settings.RemoveLogoAsync(cancellationToken);
        AdminApiLog.TenantSettingsChanged(Logger(context), Caller(context));
        return Results.NoContent();
    }

    private static async Task<IResult> ListEmailTemplatesAsync([FromServices] EmailTemplateService templates, CancellationToken cancellationToken) =>
        AdminApiResults.Ok(new ItemsResponse<EmailTemplateSummaryResponse>(
            [.. (await templates.ListAsync(cancellationToken)).Select(EmailTemplateSummaryResponse.From)]));

    private static async Task<IResult> GetEmailTemplateAsync(
        string message, string language, [FromServices] EmailTemplateService templates, CancellationToken cancellationToken) =>
        await templates.GetAsync(message, language, cancellationToken) is { } template
            ? AdminApiResults.Ok(EmailTemplateResponse.From(template))
            : EmailTemplateNotFound();

    private static async Task<IResult> SaveEmailTemplateAsync(
        HttpContext context, string message, string language, [FromServices] EmailTemplateService templates, CancellationToken cancellationToken)
    {
        // An unknown message or language is a 404 before the body is read: there's nothing to save it as.
        if (!EmailTemplateService.Exists(message, language))
            return EmailTemplateNotFound();

        var (body, problem) = await AdminApiResults.ReadAsync<EmailTemplateRequest>(context.Request, cancellationToken);
        if (body is null)
            return problem!;

        var result = await templates.SaveAsync(message, language, body.Subject, body.Body, cancellationToken);
        if (!result.Succeeded)
            return AdminApiResults.Problem(StatusCodes.Status400BadRequest, result);

        AdminApiLog.EmailTemplateChanged(Logger(context), Caller(context), message, language);
        return await templates.GetAsync(message, language, cancellationToken) is { } saved
            ? AdminApiResults.Ok(EmailTemplateResponse.From(saved))
            : EmailTemplateNotFound();
    }

    private static async Task<IResult> ResetEmailTemplateAsync(
        HttpContext context, string message, string language, [FromServices] EmailTemplateService templates, CancellationToken cancellationToken)
    {
        var result = await templates.ResetAsync(message, language, cancellationToken);
        if (!result.Succeeded)
            return EmailTemplateNotFound();

        AdminApiLog.EmailTemplateChanged(Logger(context), Caller(context), message, language);
        return Results.NoContent();
    }

    private static IResult EmailTemplateNotFound() =>
        AdminApiResults.NotFound(EmailTemplateService.NotFound.Code, EmailTemplateService.NotFound.Message);

    private static async Task<byte[]> ReadAtMostAsync(Stream body, int limit, CancellationToken cancellationToken)
    {
        var buffer = new byte[limit];
        var read = 0;
        int count;
        while (read < limit && (count = await body.ReadAsync(buffer.AsMemory(read, limit - read), cancellationToken)) > 0)
            read += count;
        return buffer[..read];
    }
}

internal static partial class AdminApiLog
{
    [LoggerMessage(Level = LogLevel.Information, Message = "Client {ClientId} changed the tenant's settings.")]
    public static partial void TenantSettingsChanged(ILogger logger, string? clientId);

    [LoggerMessage(Level = LogLevel.Information, Message = "Client {ClientId} changed the {Message} email template in {Language}.")]
    public static partial void EmailTemplateChanged(ILogger logger, string? clientId, string message, string language);
}
