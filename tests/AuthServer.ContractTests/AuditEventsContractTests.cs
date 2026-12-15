using System.Net;
using System.Text.Json;
using AuthServer.ContractTests.Hosting;

namespace AuthServer.ContractTests;

/// <summary>The tenant's audit events (ADR-0006), as a product reads them: what its own back end did, newest first.</summary>
public sealed class AuditEventsContractTests(ContractServer server)
{
    private readonly Consumer _consumer = new(server);

    [Fact]
    public async Task The_suite_s_calls_are_recorded_with_its_client_as_the_actor()
    {
        await using var cleanup = _consumer.Cleanup();
        var id = cleanup.User(await CreateDisabledUserWithALinkAsync());

        var events = await EventsAsync($"userId={id}");

        foreach (var action in new[] { "user.created", "user.link_issued", "user.disabled" })
        {
            var recorded = Assert.Single(events, item => item.GetProperty("action").GetString() == action);
            Assert.Equal("success", recorded.GetProperty("outcome").GetString());
            Assert.Equal(("client", server.Client.ClientId), Party(recorded, "actor"));
            Assert.Equal(("user", id.ToString()), Party(recorded, "subject"));
            Assert.Equal(JsonValueKind.String, recorded.GetProperty("occurredAt").ValueKind);
            Assert.Equal(JsonValueKind.Object, recorded.GetProperty("data").ValueKind);
        }
    }

    [Fact]
    public async Task Events_come_newest_first()
    {
        await using var cleanup = _consumer.Cleanup();
        var id = cleanup.User(await CreateDisabledUserWithALinkAsync());

        var actions = (await EventsAsync($"userId={id}")).Select(item => item.GetProperty("action").GetString()).ToList();

        Assert.True(actions.IndexOf("user.disabled") < actions.IndexOf("user.link_issued"), string.Join(", ", actions));
        Assert.True(actions.IndexOf("user.link_issued") < actions.IndexOf("user.created"), string.Join(", ", actions));
    }

    [Fact]
    public async Task An_event_names_no_one_by_their_address()
    {
        await using var cleanup = _consumer.Cleanup();
        var email = Consumer.NewEmail();
        using var created = await _consumer.AdminAsync(HttpMethod.Post, "users", new { email, firstName = "Unnamed", lastName = "Person" });
        var id = cleanup.User((await Consumer.JsonAsync(created, HttpStatusCode.Created)).GetProperty("id").GetGuid());

        using var response = await _consumer.AdminAsync(HttpMethod.Get, $"audit-events?userId={id}");
        var text = (await Consumer.JsonAsync(response, HttpStatusCode.OK)).GetRawText();

        Assert.DoesNotContain(email, text, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("Unnamed", text, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Events_are_filtered_by_action()
    {
        await using var cleanup = _consumer.Cleanup();
        var id = cleanup.User(await CreateDisabledUserWithALinkAsync());

        var events = await EventsAsync($"userId={id}&action=user.disabled");

        Assert.Equal("user.disabled", Assert.Single(events).GetProperty("action").GetString());
    }

    [Fact]
    public async Task Events_are_filtered_by_time()
    {
        await using var cleanup = _consumer.Cleanup();
        var id = cleanup.User(await CreateDisabledUserWithALinkAsync());

        var events = await EventsAsync($"userId={id}&since=2999-01-01T00:00:00Z");

        Assert.Empty(events);
    }

    [Fact]
    public async Task Events_come_a_page_at_a_time()
    {
        await using var cleanup = _consumer.Cleanup();
        var id = cleanup.User(await CreateDisabledUserWithALinkAsync());
        var all = (await EventsAsync($"userId={id}")).Select(item => item.GetProperty("id").GetGuid()).ToList();

        using var first = await _consumer.AdminAsync(HttpMethod.Get, $"audit-events?userId={id}&limit=1");
        var firstPage = await Consumer.JsonAsync(first, HttpStatusCode.OK);
        using var second = await _consumer.AdminAsync(HttpMethod.Get,
            $"audit-events?userId={id}&limit=1&cursor={firstPage.GetProperty("next").GetGuid()}");
        var secondPage = await Consumer.JsonAsync(second, HttpStatusCode.OK);

        Assert.Equal(all[0], Assert.Single(firstPage.GetProperty("items").EnumerateArray()).GetProperty("id").GetGuid());
        Assert.Equal(all[1], Assert.Single(secondPage.GetProperty("items").EnumerateArray()).GetProperty("id").GetGuid());
    }

    [Theory]
    [InlineData("limit=0")]
    [InlineData("limit=many")]
    [InlineData("userId=someone")]
    [InlineData("action=user.teleported")]
    [InlineData("since=yesterday")]
    [InlineData("cursor=the-end")]
    public async Task An_invalid_query_is_refused(string query)
    {
        using var response = await _consumer.AdminAsync(HttpMethod.Get, $"audit-events?{query}");

        await Consumer.ProblemAsync(response, HttpStatusCode.BadRequest, "validation_failed");
    }

    // Three calls, so three events at least, in this order: created, link issued, disabled.
    private async Task<Guid> CreateDisabledUserWithALinkAsync()
    {
        using var created = await _consumer.AdminAsync(HttpMethod.Post, "users", new { email = Consumer.NewEmail() });
        var id = (await Consumer.JsonAsync(created, HttpStatusCode.Created)).GetProperty("id").GetGuid();
        Consumer.NoContent(await _consumer.AdminAsync(HttpMethod.Post, $"users/{id}/action-email", new { actions = new[] { "verify_email", "set_password" } }));
        Consumer.NoContent(await _consumer.AdminAsync(HttpMethod.Post, $"users/{id}/disable"));
        return id;
    }

    private async Task<List<JsonElement>> EventsAsync(string query)
    {
        using var response = await _consumer.AdminAsync(HttpMethod.Get, $"audit-events?{query}&limit=100");
        var page = await Consumer.JsonAsync(response, HttpStatusCode.OK);
        return [.. page.GetProperty("items").EnumerateArray()];
    }

    private static (string? Type, string? Id) Party(JsonElement auditEvent, string member) =>
        (auditEvent.GetProperty(member).GetProperty("type").GetString(), auditEvent.GetProperty(member).GetProperty("id").GetString());
}
