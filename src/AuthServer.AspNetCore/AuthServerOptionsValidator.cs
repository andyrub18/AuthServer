using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;

namespace AuthServer.AspNetCore;

/// <summary>Settings that depend on the environment, checked when the host starts.</summary>
internal sealed class AuthServerOptionsValidator(IHostEnvironment environment) : IValidateOptions<AuthServerOptions>
{
    public ValidateOptionsResult Validate(string? name, AuthServerOptions options) =>
        options.PublicOrigin is null && !environment.IsDevelopment()
            // ADR-0003 and ADR-0004: a link built from a request's Host header could point at a site its sender chose.
            ? ValidateOptionsResult.Fail(
                "AuthServer:PublicOrigin is required outside Development: emailed links are built from it, never from a request's host.")
            : ValidateOptionsResult.Success;
}
