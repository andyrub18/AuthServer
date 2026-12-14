using System.Collections.Frozen;
using System.Reflection;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using Microsoft.Extensions.Logging;
using OpenIddict.Abstractions;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace AuthServer.AspNetCore.Protocol;

/// <summary>
/// The logger OpenIddict's transactions write to (CLAUDE.md rule 7, ADR-0005). OpenIddict logs requests and responses at Information with
/// tokens and secrets redacted, but not personal data (an introspection response's email and names, a login_hint), and at Trace it logs
/// tokens, their payloads and their claims (a security stamp among them). So every entry is rewritten, failing closed:
/// <list type="bullet">
/// <item>a template argument keeps its value only if its name is on <see cref="AllowedArguments"/>: ids, client ids, scopes, URIs,
/// handler and parameter names. Any other argument, a later one included, is written as "[redacted]";</item>
/// <item>a request or response argument is written as JSON in which only protocol parameters keep their value;</item>
/// <item>an entry that isn't a template keeps only its level, event id and exception.</item>
/// </list>
/// </summary>
internal sealed class RedactingLogger(ILogger inner) : ILogger
{
    private const string OriginalFormat = "{OriginalFormat}";
    private const string Redacted = "[redacted]";

    // The placeholders of OpenIddict's log templates (OpenIddictResources.resx, ID6xxx, checked on 7.10.1) whose values are never personal
    // or secret. Token, Claims, Payload, ReferenceId, Value and Errors are left out on purpose; Request and Response are messages.
    internal static readonly FrozenSet<string> AllowedArguments = new[]
    {
        "Identifier", "ClientId", "Client", "Type", "Claim", "Count", "Endpoint", "EventName", "HandlerName", "GrantType", "Header",
        "Method", "Parameter", "Name", "RedirectUri", "PostLogoutRedirectUri", "ResponseMode", "ResponseType", "Scope", "Scopes",
        "Audience", "Audiences", "Resource", "Resources", "StatusCode", "ContentType", "ContentLength", "Uri",
    }.ToFrozenSet(StringComparer.Ordinal);

    // Never personal: the parameters of the protocol itself, the error fields and a token's metadata. sub and client_id are ids.
    // Client-chosen values (state, nonce) and anything about a person (email, names, login_hint, username) aren't here.
    private static readonly FrozenSet<string> AllowedParameters = new[]
    {
        Parameters.ClientId, Parameters.ResponseType, Parameters.ResponseMode, Parameters.GrantType, Parameters.RedirectUri,
        Parameters.PostLogoutRedirectUri, Parameters.Scope, Parameters.Prompt, Parameters.MaxAge, Parameters.CodeChallengeMethod,
        Parameters.TokenTypeHint, Parameters.ClientAssertionType, Parameters.Resource, Parameters.Audience,
        Parameters.Error, Parameters.ErrorDescription, Parameters.ErrorUri, Parameters.TokenType, Parameters.ExpiresIn,
        Claims.Active, Claims.Issuer, Claims.Subject, Claims.Audience, Claims.ExpiresAt, Claims.IssuedAt, Claims.NotBefore,
        Claims.JwtId, Claims.TokenUsage,
        "keys",
    }.ToFrozenSet(StringComparer.Ordinal);

    // A discovery document's members, from OpenIddict's own list: public metadata, kept only in responses. In a request they would just
    // be unknown parameters, and a claim never has one of these names.
    private static readonly FrozenSet<string> DiscoveryMembers = typeof(Metadata)
        .GetFields(BindingFlags.Public | BindingFlags.Static)
        .Where(field => field.IsLiteral && field.FieldType == typeof(string))
        .Select(field => (string)field.GetRawConstantValue()!)
        .ToFrozenSet(StringComparer.Ordinal);

    // OpenIddict doesn't log inside scopes; one from elsewhere could carry anything, so none is forwarded.
    public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;

    public bool IsEnabled(LogLevel logLevel) => inner.IsEnabled(logLevel);

    public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
    {
        if (!inner.IsEnabled(logLevel))
            return;

        if (state is not IReadOnlyList<KeyValuePair<string, object?>> values
            || values.FirstOrDefault(value => value.Key == OriginalFormat).Value is not string template)
        {
            inner.Log(logLevel, eventId, exception, Redacted);
            return;
        }

        // The same template, with each argument kept, redacted, or (a message) replaced by its redacted text: structured loggers never
        // see a value that isn't allowed.
        var arguments = values
            .Where(value => value.Key != OriginalFormat)
            .Select(value => value.Value switch
            {
                OpenIddictMessage message => Redact(message),
                var allowed when AllowedArguments.Contains(value.Key) => allowed,
                _ => Redacted,
            })
            .ToArray();
#pragma warning disable CA2254 // OpenIddict's own template, passed through unchanged.
        inner.Log(logLevel, eventId, exception, template, arguments);
#pragma warning restore CA2254
    }

    internal static bool IsAllowed(string name, bool inResponse) =>
        AllowedParameters.Contains(name) || (inResponse && DiscoveryMembers.Contains(name));

    internal static string Redact(OpenIddictMessage message)
    {
        using var stream = new MemoryStream();
        using (var writer = new Utf8JsonWriter(stream, new JsonWriterOptions { Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping, Indented = true }))
        {
            writer.WriteStartObject();
            var inResponse = message is OpenIddictResponse;
            foreach (var (name, value) in message.GetParameters())
            {
                writer.WritePropertyName(name);
                if (IsAllowed(name, inResponse))
                    value.WriteTo(writer);
                else
                    writer.WriteStringValue(Redacted);
            }

            writer.WriteEndObject();
        }

        return Encoding.UTF8.GetString(stream.ToArray());
    }
}
