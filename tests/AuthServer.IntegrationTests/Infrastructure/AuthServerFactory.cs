using System.Collections.Concurrent;
using System.Net;
using AuthServer.AspNetCore;
using AuthServer.Core.Connections;
using AuthServer.Core.Email;
using AuthServer.Core.Tenancy;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.Mvc.Testing.Handlers;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Npgsql;
using Testcontainers.PostgreSql;
using Xunit.Sdk;
using Xunit.v3;

// Every test runs in parallel, those of one class too: each makes its own data.
[assembly: Parallelization(Mode = ParallelMode.All)]
[assembly: AssemblyFixture(typeof(AuthServer.IntegrationTests.Infrastructure.AuthServerFactory))]

namespace AuthServer.IntegrationTests.Infrastructure;

/// <summary>
/// The real host, against a throwaway PostgreSQL started in Docker, shared by every test.
/// Tests stay independent by creating their own users, clients, scopes and, when they need them, tenants.
/// </summary>
/// <remarks>
/// The server connects as an ordinary role, as in production, so row-level security applies to it.
/// The container's superuser is only for tests that need to look past it.
/// </remarks>
public sealed class AuthServerFactory : WebApplicationFactory<Program>, IAsyncLifetime
{
    public const string AdminEmail = "admin@authserver.test";
    public const string AdminPassword = "operators like long phrases";

    /// <summary>The server's configured public address: emailed links start with it, whatever host a request named.</summary>
    public const string PublicOrigin = "https://localhost";

    /// <summary>
    /// The address every test request comes from (a documentation range, RFC 5737). The server sees it IPv4-mapped, as Kestrel's
    /// dual-stack sockets give it; audit events store it as IPv4.
    /// </summary>
    public static readonly IPAddress ClientAddress = IPAddress.Parse("203.0.113.10");

    /// <summary>The header a test browser names another address in, or <see cref="NoAddress"/>. Only the test server reads it.</summary>
    internal const string TestAddressHeader = "X-Test-Address";

    /// <summary>A browser whose connection has no IP address, as a Unix socket's.</summary>
    public const string NoAddress = "none";

    private readonly PostgreSqlContainer _database = new PostgreSqlBuilder("postgres:17-alpine").Build();

    public CapturingEmailSender Emails { get; } = new();

    /// <summary>Every log entry the server writes, for tests that check nothing personal reaches the logs.</summary>
    public CapturingLoggerProvider Logs { get; } = new();

    /// <summary>Where the servers' calls to identity providers go (ADR-0030).</summary>
    public ProviderNetwork Providers { get; } = new();

    /// <summary>
    /// The directories that the servers may call (ADR-0035). An operator's settings are read once; here a test adds its own while they run.
    /// </summary>
    public ConcurrentQueue<AllowedDirectory> Directories { get; } = new();

    /// <summary>The key of the server's own handler for those calls.</summary>
    public const string UpstreamHandlerKey = "AuthServer.Upstream";

    /// <summary>A tenant with open sign-up, shared by the tests that don't need one of their own.</summary>
    public TestTenant Tenant { get; private set; } = null!;

    /// <summary>The operators' tenant, where the bootstrap administrator lives.</summary>
    public TestTenant System { get; private set; } = null!;

    /// <summary>The server's own connection: an ordinary role, subject to row-level security.</summary>
    public string AppConnectionString { get; private set; } = string.Empty;

    /// <summary>The container's superuser on the server's database: it bypasses row-level security.</summary>
    public string SuperuserConnectionString =>
        new NpgsqlConnectionStringBuilder(_database.GetConnectionString()) { Database = "authserver" }.ConnectionString;

    public async ValueTask InitializeAsync()
    {
        await _database.StartAsync();
        AppConnectionString = await CreateAppDatabaseAsync();

        // Start the host now, once. Started lazily, tests running in parallel would each start one.
        _ = Services;

        System = await this.FindTenantAsync(Core.Tenancy.Tenant.SystemSlug);
        Tenant = await this.CreateTenantAsync(SignUpMode.Open);
    }

    /// <summary>A client that keeps cookies and doesn't follow redirects, like a browser driven step by step.</summary>
    public TestBrowser CreateBrowser() => CreateBrowser(this);

    /// <summary>A browser for <paramref name="host"/>: this server or one made from it, such as <see cref="WithTraceLogging"/>.</summary>
    /// <param name="address">Where its requests come from: an IP address, or <see cref="NoAddress"/>. <see cref="ClientAddress"/> by default.</param>
    public static TestBrowser CreateBrowser(WebApplicationFactory<Program> host, string? address = null)
    {
        ArgumentNullException.ThrowIfNull(host);
        var cookies = new CookieContainer();
        HttpClient http;
        // Tests share hosts, and a host lists its clients without a lock of its own. The first client also starts it: once.
        lock (host)
            http = host.CreateDefaultClient(new Uri("https://localhost"), new CookieContainerHandler(cookies));
        if (address is not null)
            http.DefaultRequestHeaders.Add(TestAddressHeader, address);
        return new TestBrowser(http, cookies);
    }

    /// <summary>
    /// A second server on the same database, with settings or services of its own. The base class lists the servers it makes, to
    /// dispose of them, without a lock of its own: two tests at once could lose one, or break the list.
    /// </summary>
    public new WebApplicationFactory<Program> WithWebHostBuilder(Action<IWebHostBuilder> configuration)
    {
        lock (_making)
            return base.WithWebHostBuilder(configuration);
    }

    private readonly Lock _making = new();

    /// <summary>
    /// A second server on the same database with some of ADR-0023's limits on, which this one has off: each setting is a name under
    /// <c>AuthServer:RateLimits</c>, such as <c>FailedSignInsPerIp:Permits</c>. Its counters are its own.
    /// </summary>
    public WebApplicationFactory<Program> WithLimits(
        IEnumerable<(string Name, string Value)> limits, Action<IServiceCollection>? services = null, params (string Name, string Value)[] settings) =>
        WithWebHostBuilder(builder =>
        {
            foreach (var (name, value) in limits)
                builder.UseSetting($"AuthServer:RateLimits:{name}", value);
            foreach (var (name, value) in settings)
                builder.UseSetting(name, value);
            if (services is not null)
                builder.ConfigureTestServices(services);
        });

    /// <summary>
    /// A second server on the same database, with OpenIddict, or another <paramref name="category"/>, logging at Trace (its most
    /// talkative level: tokens, payloads, claims) into the same <see cref="Logs"/>. Its signing keys are its own: drive a whole flow through it, with <see cref="CreateBrowser(WebApplicationFactory{Program})"/>.
    /// </summary>
    public WebApplicationFactory<Program> WithTraceLogging(string category = "OpenIddict") =>
        WithWebHostBuilder(builder => builder.ConfigureLogging(logging => logging.AddFilter<CapturingLoggerProvider>(category, LogLevel.Trace)));

    /// <summary>
    /// A server where one failed sign-in spends an IP address's budget, for 15 minutes. Shared: give each test's browsers addresses of
    /// their own (<see cref="NewAddress"/>).
    /// </summary>
    public WebApplicationFactory<Program> OneFailure => _oneFailure.Value;

    private readonly Lazy<WebApplicationFactory<Program>> _oneFailure;

    /// <summary>A server with <see cref="TestThemes"/> (ADR-0037), shared. This one has none, so every tenant's theme is gone there.</summary>
    public WebApplicationFactory<Program> Themed => _themed.Value;

    private readonly Lazy<WebApplicationFactory<Program>> _themed;

    public AuthServerFactory()
    {
        _oneFailure = new(() => WithLimits([("FailedSignInsPerIp:Permits", "1")]));
        _themed = new(() => WithLimits([], settings: [.. TestThemes.Settings.Select(setting => ($"AuthServer:{setting.Name}", setting.Value))]));
    }

    /// <summary>An IP address no other test sends requests from (a range reserved for tests, RFC 2544).</summary>
    public static string NewAddress()
    {
        var number = Interlocked.Increment(ref _addresses);
        return $"198.18.{number / 250}.{(number % 250) + 1}";
    }

    private static int _addresses;

    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        builder.UseEnvironment("Testing");
        builder.UseSetting("ConnectionStrings:AuthServer", AppConnectionString);
        builder.UseSetting("Database:ApplyMigrationsOnStartup", "true");
        builder.UseSetting("AuthServer:Credentials:Mode", "Ephemeral");
        builder.UseSetting("AuthServer:PublicOrigin", PublicOrigin);
        builder.UseSetting("AuthServer:Bootstrap:Email", AdminEmail);
        builder.UseSetting("AuthServer:Bootstrap:Password", AdminPassword);
        // Every test comes from one address and many share a user: the limits (ADR-0023) are for the tests about them (WithLimits).
        foreach (var limit in new[] { "FailedSignInsPerIp:Permits", "ChecksAtOncePerIp", "SignInsPerEmail:Permits", "EmailRequestsPerIp:Permits", "RequestsPerServiceClient:Permits" })
            builder.UseSetting($"AuthServer:RateLimits:{limit}", "0");
        // The longest there is: a server's own sweep, minutes after it starts, must not take the old events of tests about the retention.
        builder.UseSetting("AuthServer:AuditRetention", "36500");
        builder.ConfigureLogging(logging => logging.AddProvider(Logs));
        builder.ConfigureTestServices(services =>
        {
            services.AddSingleton<IEmailSender>(Emails);
            services.AddSingleton<IStartupFilter, ClientAddressStartupFilter>();
            services.PostConfigure<LdapSettings>(settings => settings.Allowed = Directories);
            services.AddKeyedSingleton(UpstreamHandlerKey, (_, _) => Providers.Handler(() => Server.CreateHandler()));

            // An embedding app's own Identity cookies: AuthServer must never sign anyone out of them.
            services.AddAuthentication()
                .AddCookie(IdentityConstants.ExternalScheme)
                .AddCookie(IdentityConstants.TwoFactorUserIdScheme);

            // Check the security stamp on every request rather than every 30 minutes, so each test goes through the refresh of the
            // session's claims (OnRefreshingPrincipal): a claim lost there would sign users out half an hour after signing in.
            services.Configure<SecurityStampValidatorOptions>(
                AuthServerDefaults.AuthenticationScheme, options => options.ValidationInterval = TimeSpan.Zero);
        });
    }

    // The test server gives requests no remote address; a real server always has one.
    private sealed class ClientAddressStartupFilter : IStartupFilter
    {
        public Action<IApplicationBuilder> Configure(Action<IApplicationBuilder> next) => app =>
        {
            app.Use((context, nextMiddleware) =>
            {
                context.Connection.RemoteIpAddress = context.Request.Headers[TestAddressHeader].ToString() switch
                {
                    "" => ClientAddress.MapToIPv6(),
                    NoAddress => null,
                    var address => IPAddress.Parse(address),
                };
                return nextMiddleware(context);
            });
            next(app);
        };
    }

    /// <summary>The role and database the deployment instructions ask for (deploy/postgres/init).</summary>
    private async Task<string> CreateAppDatabaseAsync()
    {
        await using var connection = new NpgsqlConnection(_database.GetConnectionString());
        await connection.OpenAsync();

        foreach (var sql in new[]
        {
            "CREATE ROLE authserver_app LOGIN PASSWORD 'app-passw0rd' NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS",
            "CREATE DATABASE authserver OWNER authserver_app",
        })
        {
            await using var command = new NpgsqlCommand(sql, connection);
            await command.ExecuteNonQueryAsync();
        }

        return new NpgsqlConnectionStringBuilder(_database.GetConnectionString())
        {
            Database = "authserver",
            Username = "authserver_app",
            Password = "app-passw0rd",
            // Under PostgreSQL's 100, which the tests' other servers and the superuser share: a burst waits for a connection instead of failing.
            MaxPoolSize = 40,
        }.ConnectionString;
    }

    public override async ValueTask DisposeAsync()
    {
        await base.DisposeAsync();
        await _database.DisposeAsync();
    }
}

/// <summary>Keeps each log entry's text, its structured values and its exception, at the levels the server's settings let through.</summary>
public sealed class CapturingLoggerProvider : ILoggerProvider
{
    private readonly ConcurrentQueue<string> _entries = new();

    public ILogger CreateLogger(string categoryName) => new Logger(categoryName, _entries);

    public bool Contains(string text) => Count(text) > 0;

    /// <summary>How many entries contain <paramref name="text"/>.</summary>
    public int Count(string text) => _entries.Count(entry => entry.Contains(text, StringComparison.OrdinalIgnoreCase));

    public void Dispose()
    {
    }

    private sealed class Logger(string category, ConcurrentQueue<string> entries) : ILogger
    {
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
        {
            var values = state is IEnumerable<KeyValuePair<string, object?>> pairs
                ? string.Join(" ", pairs.Select(pair => $"{pair.Key}={pair.Value}"))
                : string.Empty;
            entries.Enqueue($"{category}[{eventId.Id}]: {formatter(state, exception)} {values} {exception}");
        }
    }
}

public sealed class CapturingEmailSender : IEmailSender
{
    private readonly ConcurrentQueue<EmailMessage> _messages = new();
    private readonly ConcurrentDictionary<string, Func<string, Exception>> _refused = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, HeldEmail> _held = new(StringComparer.OrdinalIgnoreCase);

    public async Task SendAsync(EmailMessage message, CancellationToken cancellationToken = default)
    {
        if (_refused.TryGetValue(message.To, out var failure))
            throw failure(message.To);

        if (_held.TryGetValue(message.To, out var held))
        {
            // As a slow mail server does, to a sender that gives up when its token is cancelled.
            held.RequestAborted = new HttpContextAccessor().HttpContext?.RequestAborted ?? CancellationToken.None;
            held.Started.TrySetResult();
            await held.Released.Task.WaitAsync(cancellationToken);
        }

        _messages.Enqueue(message);
    }

    /// <summary>
    /// Makes every email to <paramref name="address"/> fail, by default as a mail server refusing a recipient does: its answer
    /// quotes the address. Use an address no other test sends to.
    /// </summary>
    public void Refuse(string address, Func<string, Exception>? failure = null) =>
        _refused[address] = failure ?? (to => new InvalidOperationException($"5.1.1 <{to}>: Recipient address rejected"));

    /// <summary>Lets emails to <paramref name="address"/> through again after <see cref="Refuse"/>: the mail server is back.</summary>
    public void Accept(string address) => _refused.TryRemove(address, out _);

    /// <summary>Holds every email to <paramref name="address"/> until the test releases it. Use an address no other test sends to.</summary>
    public HeldEmail Hold(string address) => _held.GetOrAdd(address, _ => new HeldEmail());

    public EmailMessage? LastSentTo(string address) =>
        _messages.LastOrDefault(message => string.Equals(message.To, address, StringComparison.OrdinalIgnoreCase));

    public IReadOnlyList<EmailMessage> SentTo(string address) =>
        [.. _messages.Where(message => string.Equals(message.To, address, StringComparison.OrdinalIgnoreCase))];

    /// <summary>
    /// The <paramref name="count"/>th email sent to <paramref name="address"/>, once it's sent: "forgot password" sends its emails
    /// in the background, after the page answered (ADR-0014).
    /// </summary>
    public async Task<EmailMessage> WaitForAsync(string address, int count = 1)
    {
        await TestData.EventuallyAsync(() => Task.FromResult(SentTo(address).Count >= count));
        return SentTo(address)[count - 1];
    }
}

/// <summary>An email <see cref="CapturingEmailSender.Hold"/> keeps back: <see cref="Started"/> once the server is sending it.</summary>
public sealed class HeldEmail
{
    public TaskCompletionSource Started { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

    /// <summary>The token of the request that sends it: a test checks the server saw a dropped connection.</summary>
    public CancellationToken RequestAborted { get; set; }

    public TaskCompletionSource Released { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
}
