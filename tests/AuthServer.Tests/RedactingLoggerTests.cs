using System.Security.Claims;
using System.Text.Json;
using AuthServer.AspNetCore.Protocol;
using Microsoft.Extensions.Logging;
using OpenIddict.Abstractions;

namespace AuthServer.Tests;

/// <summary>OpenIddict's request and response logs keep protocol parameters and lose everything else (CLAUDE.md rule 7, ADR-0005).</summary>
public sealed class RedactingLoggerTests
{
    private const string Email = "person@example.test";

    [Fact]
    public void Only_protocol_parameters_keep_their_value()
    {
        var response = new OpenIddictResponse
        {
            ["active"] = true,
            ["sub"] = "0193f6a2-7c1e-7d4b-9a3f-2b6c8e1d4f50",
            ["client_id"] = "app",
            ["scope"] = "openid email",
            ["email"] = Email,
            ["name"] = "A Person",
            ["login_hint"] = Email,
            ["state"] = "opaque",
            ["a_claim_added_later"] = "value",
            ["access_token"] = "a-token",
        };

        using var document = JsonDocument.Parse(RedactingLogger.Redact(response));

        var root = document.RootElement;
        Assert.True(root.GetProperty("active").GetBoolean());
        Assert.Equal("0193f6a2-7c1e-7d4b-9a3f-2b6c8e1d4f50", root.GetProperty("sub").GetString());
        Assert.Equal("app", root.GetProperty("client_id").GetString());
        Assert.Equal("openid email", root.GetProperty("scope").GetString());
        foreach (var name in new[] { "email", "name", "login_hint", "state", "a_claim_added_later", "access_token" })
            Assert.Equal("[redacted]", root.GetProperty(name).GetString());
    }

    [Theory]
    [InlineData("issuer")]
    [InlineData("jwks_uri")]
    [InlineData("introspection_endpoint")]
    [InlineData("scopes_supported")]
    public void Discovery_members_keep_their_value(string name) => Assert.True(RedactingLogger.IsAllowed(name, inResponse: true));

    [Fact]
    public void Discovery_members_mean_nothing_in_a_request()
    {
        var request = new OpenIddictRequest { ["client_id"] = "app", ["introspection_endpoint"] = Email, ["scopes_supported"] = Email };

        using var document = JsonDocument.Parse(RedactingLogger.Redact(request));

        Assert.Equal("app", document.RootElement.GetProperty("client_id").GetString());
        Assert.Equal("[redacted]", document.RootElement.GetProperty("introspection_endpoint").GetString());
        Assert.Equal("[redacted]", document.RootElement.GetProperty("scopes_supported").GetString());
    }

    // An introspection or userinfo response can carry any claim: only OpenIddict's own discovery members are kept, not look-alikes.
    [Theory]
    [InlineData("backup_endpoint")]
    [InlineData("languages_supported")]
    public void A_claim_that_looks_like_a_discovery_member_is_redacted(string name) =>
        Assert.False(RedactingLogger.IsAllowed(name, inResponse: true));

    [Fact]
    public void A_trace_entry_keeps_ids_and_loses_the_token_and_its_claims()
    {
        var inner = new ListLogger();
        var logger = new RedactingLogger(inner);
        const string token = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl";

        // OpenIddict's ID6001 and ID6014 templates, with the values OpenIddict passes.
        logger.LogTrace(6001, "The token '{Token}' was successfully validated and the following claims could be extracted: {Claims}.",
            token, new[] { new Claim("email", Email), new Claim("authserver_security_stamp", "STAMP") });
        logger.LogTrace(6014, "The token payload ({Payload}) was successfully attached to the token entry '{Identifier}' of type '{Type}'.",
            token, "token-1", "access_token");

        Assert.All(inner.Entries, entry =>
        {
            Assert.DoesNotContain(token, entry.Message);
            Assert.DoesNotContain(Email, entry.Message);
            Assert.DoesNotContain("STAMP", entry.Message);
        });
        Assert.Equal("The token '[redacted]' was successfully validated and the following claims could be extracted: [redacted].", inner.Entries[0].Message);
        Assert.Equal("The token payload ([redacted]) was successfully attached to the token entry 'token-1' of type 'access_token'.", inner.Entries[1].Message);
    }

    [Fact]
    public void An_argument_not_on_the_list_is_redacted()
    {
        var inner = new ListLogger();

        new RedactingLogger(inner).LogInformation("Client {ClientId} sent {SomethingAddedLater}.", "app", Email);

        Assert.Equal("Client app sent [redacted].", inner.Entries[0].Message);
    }

    [Fact]
    public void An_entry_that_isn_t_a_template_keeps_only_its_event()
    {
        var inner = new ListLogger();

        new RedactingLogger(inner).Log(LogLevel.Information, new EventId(7), Email, null, (state, _) => state);

        Assert.Equal((7, "[redacted]"), inner.Entries[0]);
    }

    [Fact]
    public void Scopes_are_not_forwarded()
    {
        var inner = new ListLogger();

        using var scope = new RedactingLogger(inner).BeginScope(Email);

        Assert.Null(scope);
        Assert.Empty(inner.Scopes);
    }

    [Fact]
    public void A_logged_message_is_written_redacted_and_allowed_arguments_pass_through()
    {
        var inner = new ListLogger();
        var logger = new RedactingLogger(inner);

        logger.LogInformation(6142, "The response was successfully returned as a JSON document: {Response}.",
            new OpenIddictResponse { ["active"] = true, ["email"] = Email });
        logger.LogInformation("The token {Identifier} was revoked.", "token-1");

        Assert.Equal(6142, inner.Entries[0].EventId);
        Assert.DoesNotContain(Email, inner.Entries[0].Message);
        Assert.Contains("\"email\": \"[redacted]\"", inner.Entries[0].Message);
        Assert.Contains("\"active\": true", inner.Entries[0].Message);
        Assert.Equal("The token token-1 was revoked.", inner.Entries[1].Message);
    }

    private sealed class ListLogger : ILogger
    {
        public List<(int EventId, string Message)> Entries { get; } = [];

        public List<object> Scopes { get; } = [];

        public IDisposable? BeginScope<TState>(TState state) where TState : notnull
        {
            Scopes.Add(state);
            return new Scope();
        }

        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter) =>
            Entries.Add((eventId.Id, formatter(state, exception)));

        private sealed class Scope : IDisposable
        {
            public void Dispose()
            {
            }
        }
    }
}
