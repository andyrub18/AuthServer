using System.Net;
using System.Reflection;
using System.Security.Claims;
using System.Text.RegularExpressions;
using AuthServer.AspNetCore;
using AuthServer.AspNetCore.Audit;
using AuthServer.AspNetCore.Identity;
using AuthServer.Core.Audit;
using AuthServer.Core.Tenancy;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Options;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace AuthServer.Tests;

public sealed partial class AuditTests
{
    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    [Fact]
    public async Task An_event_takes_its_actor_address_and_time_from_the_request()
    {
        var time = new FixedTime(new DateTimeOffset(2026, 12, 14, 9, 30, 0, TimeSpan.Zero));
        var audit = new FakeAudit(time) { IpAddress = IPAddress.Parse("198.51.100.7") };
        var userId = Guid.NewGuid();
        audit.Service.Identify(AuditActor.User(userId));

        await audit.Service.RecordAsync(new AuditRecord(AuditActions.UserSignedOut, AuditSubject.User(userId), ClientId: "web"));

        var e = Assert.Single(audit.Events);
        Assert.Equal((time.GetUtcNow(), AuditOutcomes.Success, (string?)null), (e.OccurredAt, e.Outcome, e.Reason));
        Assert.Equal((AuditActorTypes.User, userId.ToString()), (e.ActorType, e.ActorId));
        Assert.Equal((AuditSubjectTypes.User, userId.ToString(), "web"), (e.SubjectType, e.SubjectId, e.ClientId));
        Assert.Equal(IPAddress.Parse("198.51.100.7"), e.IpAddress);
        Assert.Null(e.Data);
    }

    [Fact]
    public async Task An_event_s_own_actor_replaces_the_request_s_for_that_event_only()
    {
        var audit = new FakeAudit();
        var userId = Guid.NewGuid();
        audit.Service.Identify(AuditActor.User(userId));

        await audit.Service.RecordAsync(new AuditRecord(AuditActions.UserSignInFailed, Reason: AuditReasons.WrongPassword, Actor: AuditActor.Anonymous));
        await audit.Service.RecordAsync(new AuditRecord(AuditActions.UserSignedOut));

        Assert.Equal(AuditActorTypes.Anonymous, audit.Events[0].ActorType);
        Assert.Equal((AuditActorTypes.User, userId.ToString()), (audit.Events[1].ActorType, audit.Events[1].ActorId));
    }

    [Fact]
    public async Task An_event_with_a_reason_is_a_failure()
    {
        var audit = new FakeAudit();

        await audit.Service.RecordAsync(new AuditRecord(AuditActions.UserSignInFailed, Reason: AuditReasons.UnknownAccount));

        var e = Assert.Single(audit.Events);
        Assert.Equal((AuditOutcomes.Failure, AuditReasons.UnknownAccount), (e.Outcome, e.Reason));
        Assert.Equal((AuditActorTypes.System, null, null), (e.ActorType, e.ActorId, e.SubjectType));
    }

    [Fact]
    public async Task An_event_s_data_is_read_back_as_it_was_given()
    {
        var audit = new FakeAudit();
        var data = new Dictionary<string, string> { ["scopes"] = "openid profile", ["session_id"] = Guid.NewGuid().ToString() };

        await audit.Service.RecordAsync(new AuditRecord(AuditActions.AuthorizationGranted, Data: data));
        await audit.Service.RecordAsync(new AuditRecord(AuditActions.UserSignedOut, Data: new Dictionary<string, string>()));

        Assert.Equal(data, AuditService.DataOf(audit.Events[0]));
        Assert.Null(audit.Events[1].Data);
        Assert.Empty(AuditService.DataOf(audit.Events[1]));
    }

    [Theory]
    [InlineData(0, 1)]
    [InlineData(-5, 1)]
    [InlineData(10, 10)]
    [InlineData(1_000, AuditService.MaxPageSize)]
    public async Task A_page_holds_between_one_and_the_most_events(int asked, int expected)
    {
        var audit = new FakeAudit();
        for (var i = 0; i < AuditService.MaxPageSize + 5; i++)
            await audit.Service.RecordAsync(new AuditRecord(AuditActions.UserSignedIn));

        var page = await audit.Service.ListAsync(new AuditQuery(Limit: asked), Cancellation);

        Assert.Equal(expected, page.Items.Count);
        Assert.Equal(page.Items[^1].Id, page.Next);
    }

    [Fact]
    public async Task The_last_page_has_no_next_cursor()
    {
        var audit = new FakeAudit();
        for (var i = 0; i < 3; i++)
            await audit.Service.RecordAsync(new AuditRecord(AuditActions.UserSignedIn));

        Assert.Null((await audit.Service.ListAsync(new AuditQuery(Limit: 3), Cancellation)).Next);
    }

    // The codes are a contract: the admin API filters by them, and products read them. AuditActions.All is what the API accepts.
    [Fact]
    public void Every_action_is_a_listed_dotted_code_that_fits_its_column()
    {
        var declared = typeof(AuditActions).GetFields(BindingFlags.Public | BindingFlags.Static)
            .Where(field => field.IsLiteral)
            .Select(field => (string)field.GetRawConstantValue()!)
            .ToList();

        Assert.Equal(declared.Order(StringComparer.Ordinal), AuditActions.All.Order(StringComparer.Ordinal));
        Assert.Equal(AuditActions.All.Count, AuditActions.All.Distinct().Count());
        Assert.All(AuditActions.All, action => Assert.Matches(ActionCode(), action));
        Assert.All(AuditActions.All, action => Assert.InRange(action.Length, 3, 64));
    }

    [Fact]
    public void Reasons_and_types_are_codes_that_fit_their_columns()
    {
        static IEnumerable<string> Codes(Type type) => type.GetFields(BindingFlags.Public | BindingFlags.Static)
            .Where(field => field.IsLiteral).Select(field => (string)field.GetRawConstantValue()!);

        Assert.All(Codes(typeof(AuditReasons)), reason => Assert.Matches(Code(), reason));
        Assert.All(Codes(typeof(AuditReasons)), reason => Assert.InRange(reason.Length, 1, 64));
        Assert.All(
            Codes(typeof(AuditActorTypes)).Concat(Codes(typeof(AuditSubjectTypes))).Concat(Codes(typeof(AuditOutcomes))),
            type => Assert.InRange(type.Length, 1, 16));
    }

    [Fact]
    public void Outside_a_request_the_actor_is_the_system()
    {
        var context = Context(http: null);

        Assert.Equal(AuditActor.System, context.Actor);
        Assert.Null(context.IpAddress);
    }

    [Fact]
    public void A_request_without_a_session_is_anonymous()
    {
        var http = new DefaultHttpContext();
        // The host app's own sign-in: not one of AuthServer's identities.
        http.User = new ClaimsPrincipal(new ClaimsIdentity([new Claim(ClaimTypes.NameIdentifier, Guid.NewGuid().ToString())], "HostApp"));

        Assert.Equal(AuditActor.Anonymous, Context(http).Actor);
    }

    [Fact]
    public void A_session_of_this_tenant_is_its_user()
    {
        var userId = Guid.NewGuid();
        var http = new DefaultHttpContext { User = Session(Tenant.Id, userId) };

        Assert.Equal(AuditActor.User(userId), Context(http).Actor);
    }

    [Fact]
    public void A_session_of_another_tenant_is_anonymous_here()
    {
        var http = new DefaultHttpContext { User = Session(Guid.NewGuid(), Guid.NewGuid()) };

        Assert.Equal(AuditActor.Anonymous, Context(http).Actor);
    }

    [Fact]
    public void An_admin_api_call_is_its_service_client()
    {
        var http = new DefaultHttpContext
        {
            User = new ClaimsPrincipal(new ClaimsIdentity([new Claim(Claims.Subject, "back-end")], AuthServerDefaults.AdminApiAuthenticationScheme)),
        };

        Assert.Equal(AuditActor.Client("back-end"), Context(http).Actor);
    }

    [Fact]
    public void An_identified_actor_replaces_the_request_s()
    {
        var http = new DefaultHttpContext { User = Session(Tenant.Id, Guid.NewGuid()) };
        var context = Context(http);
        var operatorId = Guid.NewGuid().ToString();

        context.Identify(AuditActor.Operator(operatorId));

        Assert.Equal(AuditActor.Operator(operatorId), context.Actor);
    }

    [Fact]
    public void An_operator_acting_in_another_tenant_leaves_no_address_there()
    {
        var http = new DefaultHttpContext();
        http.Connection.RemoteIpAddress = IPAddress.Parse("203.0.113.10");
        var context = Context(http);

        context.Identify(AuditActor.Operator(Guid.NewGuid().ToString()));

        Assert.Null(context.IpAddress);
    }

    [Theory]
    [InlineData("::ffff:203.0.113.10", "203.0.113.10")]
    [InlineData("203.0.113.10", "203.0.113.10")]
    [InlineData("2001:db8::1", "2001:db8::1")]
    public void An_ipv4_client_of_a_dual_stack_server_is_recorded_as_ipv4(string remote, string recorded)
    {
        var http = new DefaultHttpContext();
        http.Connection.RemoteIpAddress = IPAddress.Parse(remote);

        Assert.Equal(IPAddress.Parse(recorded), Context(http).IpAddress);
    }

    private sealed class FixedTime(DateTimeOffset now) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => now;
    }

    private static readonly CurrentTenant Tenant = new(Guid.NewGuid(), "acme", "Acme", SignUpMode.Closed);

    private static HttpAuditContext Context(HttpContext? http)
    {
        var tenants = new TenantContext();
        tenants.Use(Tenant);
        return new HttpAuditContext(new HttpContextAccessor { HttpContext = http }, tenants, Options.Create(new IdentityOptions()));
    }

    // As Identity's claims factory builds a session: its authentication type isn't the cookie scheme's name.
    private static ClaimsPrincipal Session(Guid tenantId, Guid userId) => new(new ClaimsIdentity(
        [new Claim(new IdentityOptions().ClaimsIdentity.UserIdClaimType, userId.ToString()), new Claim(AuthServerClaims.TenantId, tenantId.ToString())],
        IdentityConstants.ApplicationScheme));

    [GeneratedRegex("^[a-z]+(_[a-z]+)*\\.[a-z]+(_[a-z]+)*$")]
    private static partial Regex ActionCode();

    [GeneratedRegex("^[a-z]+(_[a-z]+)*$")]
    private static partial Regex Code();
}
