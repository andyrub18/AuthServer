using System.Net;
using System.Text.Json;
using AuthServer.ContractTests.Hosting;

namespace AuthServer.ContractTests;

/// <summary>The admin API's users (ADR-0004, ADR-0007), as a product's back end uses them.</summary>
public sealed class UsersContractTests(ContractServer server)
{
    private readonly Consumer _consumer = new(server);

    [Fact]
    public async Task Creating_a_user_answers_201_with_the_user_and_its_location()
    {
        await using var cleanup = _consumer.Cleanup();
        var email = Consumer.NewEmail();

        using var response = await _consumer.AdminAsync(HttpMethod.Post, "users",
            new { email, firstName = "Ada", lastName = "Lovelace", language = "fr" });

        var user = await Consumer.JsonAsync(response, HttpStatusCode.Created);
        var id = cleanup.User(user.GetProperty("id").GetGuid());
        Assert.EndsWith($"/api/admin/v1/users/{id}", response.Headers.Location?.OriginalString);
        Assert.Equal(email, user.GetProperty("email").GetString());
        Assert.False(user.GetProperty("emailVerified").GetBoolean());
        Assert.Equal(("Ada", "Lovelace", "fr"),
            (user.GetProperty("firstName").GetString(), user.GetProperty("lastName").GetString(), user.GetProperty("language").GetString()));
        Assert.Equal("invited", user.GetProperty("status").GetString());
        Assert.Equal(JsonValueKind.String, user.GetProperty("createdAt").ValueKind);
        Assert.Equal(JsonValueKind.Null, user.GetProperty("disabledAt").ValueKind);
        Assert.False(user.GetProperty("mfaEnabled").GetBoolean());
        Assert.False(user.GetProperty("mfaRequired").GetBoolean());
        Assert.Equal(0, user.GetProperty("passkeyCount").GetInt32());
    }

    [Fact]
    public async Task Resetting_a_user_s_second_factor_answers_204_whether_or_not_they_had_one()
    {
        await using var cleanup = _consumer.Cleanup();
        var id = cleanup.User(await CreateAsync(Consumer.NewEmail()));

        using var reset = await _consumer.AdminAsync(HttpMethod.Post, $"users/{id}/mfa/reset");
        using var read = await _consumer.AdminAsync(HttpMethod.Get, $"users/{id}");

        Consumer.NoContent(reset);
        Assert.False((await Consumer.JsonAsync(read, HttpStatusCode.OK)).GetProperty("mfaEnabled").GetBoolean());
    }

    [Fact]
    public async Task A_second_factor_is_required_of_one_user_until_it_no_longer_is()
    {
        await using var cleanup = _consumer.Cleanup();

        using var created = await _consumer.AdminAsync(HttpMethod.Post, "users", new { email = Consumer.NewEmail(), mfaRequired = true });
        var user = await Consumer.JsonAsync(created, HttpStatusCode.Created);
        var id = cleanup.User(user.GetProperty("id").GetGuid());
        using var reset = await _consumer.AdminAsync(HttpMethod.Post, $"users/{id}/mfa/reset");
        using var renamed = await _consumer.AdminAsync(HttpMethod.Patch, $"users/{id}", Consumer.MergePatch("{\"firstName\":\"Grace\"}"));
        using var cleared = await _consumer.AdminAsync(HttpMethod.Patch, $"users/{id}", Consumer.MergePatch("{\"mfaRequired\":null}"));
        using var lifted = await _consumer.AdminAsync(HttpMethod.Patch, $"users/{id}", Consumer.MergePatch("{\"mfaRequired\":false}"));
        using var read = await _consumer.AdminAsync(HttpMethod.Get, $"users/{id}");

        Assert.True(user.GetProperty("mfaRequired").GetBoolean());
        Consumer.NoContent(reset);
        Assert.True((await Consumer.JsonAsync(renamed, HttpStatusCode.OK)).GetProperty("mfaRequired").GetBoolean());
        await Consumer.ProblemAsync(cleared, HttpStatusCode.BadRequest, "validation_failed");
        Assert.False((await Consumer.JsonAsync(lifted, HttpStatusCode.OK)).GetProperty("mfaRequired").GetBoolean());
        Assert.False((await Consumer.JsonAsync(read, HttpStatusCode.OK)).GetProperty("mfaRequired").GetBoolean());
    }

    [Fact]
    public async Task A_given_id_becomes_the_user_s_id()
    {
        await using var cleanup = _consumer.Cleanup();
        var id = cleanup.User(Guid.CreateVersion7());

        using var response = await _consumer.AdminAsync(HttpMethod.Post, "users", new { email = Consumer.NewEmail(), id });

        Assert.Equal(id, (await Consumer.JsonAsync(response, HttpStatusCode.Created)).GetProperty("id").GetGuid());
    }

    [Fact]
    public async Task An_address_already_used_answers_409_with_the_existing_user_s_id()
    {
        await using var cleanup = _consumer.Cleanup();
        var email = Consumer.NewEmail();
        var id = cleanup.User(await CreateAsync(email));

        using var response = await _consumer.AdminAsync(HttpMethod.Post, "users", new { email = email.ToUpperInvariant() });

        var problem = await Consumer.ProblemAsync(response, HttpStatusCode.Conflict, "user.email_taken");
        Assert.Equal(id, problem.GetProperty("userId").GetGuid());
    }

    [Fact]
    public async Task A_user_is_read_by_id_and_found_by_exact_address()
    {
        await using var cleanup = _consumer.Cleanup();
        var email = Consumer.NewEmail();
        var id = cleanup.User(await CreateAsync(email));

        using var read = await _consumer.AdminAsync(HttpMethod.Get, $"users/{id}");
        using var found = await _consumer.AdminAsync(HttpMethod.Post, "users/lookup", new { email });
        using var unknown = await _consumer.AdminAsync(HttpMethod.Post, "users/lookup", new { email = Consumer.NewEmail() });

        Assert.Equal(email, (await Consumer.JsonAsync(read, HttpStatusCode.OK)).GetProperty("email").GetString());
        Assert.Equal(id, Assert.Single(Consumer.Items(await Consumer.JsonAsync(found, HttpStatusCode.OK))).GetProperty("id").GetGuid());
        Assert.Empty(Consumer.Items(await Consumer.JsonAsync(unknown, HttpStatusCode.OK)));
    }

    [Fact]
    public async Task A_search_matches_part_of_an_address_ignoring_case_a_page_at_a_time()
    {
        await using var cleanup = _consumer.Cleanup();
        var marker = Consumer.Unique("search");
        var ids = new HashSet<Guid>();
        for (var i = 0; i < 3; i++)
            ids.Add(cleanup.User(await CreateAsync($"{marker}-{i}@example.test")));

        using var first = await _consumer.AdminAsync(HttpMethod.Post, "users/search", new { query = marker.ToUpperInvariant(), limit = 2 });
        var firstPage = await Consumer.JsonAsync(first, HttpStatusCode.OK);
        using var second = await _consumer.AdminAsync(HttpMethod.Post, "users/search",
            new { query = marker, limit = 2, cursor = firstPage.GetProperty("next").GetGuid() });
        var secondPage = await Consumer.JsonAsync(second, HttpStatusCode.OK);

        var firstIds = Ids(firstPage);
        var secondIds = Ids(secondPage);
        Assert.Equal(2, firstIds.Count);
        Assert.Single(secondIds);
        Assert.Equal(ids.Order(), firstIds.Concat(secondIds).Order());
        Assert.Equal(JsonValueKind.Null, secondPage.GetProperty("next").ValueKind);
    }

    [Fact]
    public async Task A_search_filters_by_status()
    {
        await using var cleanup = _consumer.Cleanup();
        var marker = Consumer.Unique("status");
        var invited = cleanup.User(await CreateAsync($"{marker}-a@example.test"));
        var disabled = cleanup.User(await CreateAsync($"{marker}-b@example.test"));
        Consumer.NoContent(await _consumer.AdminAsync(HttpMethod.Post, $"users/{disabled}/disable"));

        using var disabledOnly = await _consumer.AdminAsync(HttpMethod.Post, "users/search", new { query = marker, status = "disabled" });
        using var invitedOnly = await _consumer.AdminAsync(HttpMethod.Post, "users/search", new { query = marker, status = "invited" });
        using var activeOnly = await _consumer.AdminAsync(HttpMethod.Post, "users/search", new { query = marker, status = "active" });

        Assert.Equal([disabled], Ids(await Consumer.JsonAsync(disabledOnly, HttpStatusCode.OK)));
        Assert.Equal([invited], Ids(await Consumer.JsonAsync(invitedOnly, HttpStatusCode.OK)));
        Assert.Empty(Ids(await Consumer.JsonAsync(activeOnly, HttpStatusCode.OK)));
    }

    [Theory]
    [InlineData("{\"limit\":0}")]
    [InlineData("{\"status\":\"unknown\"}")]
    [InlineData("{\"cursor\":\"not an id\"}")]
    public async Task An_invalid_search_is_refused(string json)
    {
        using var response = await _consumer.AdminAsync(HttpMethod.Post, "users/search", json);

        await Consumer.ProblemAsync(response, HttpStatusCode.BadRequest, "validation_failed");
    }

    [Fact]
    public async Task A_merge_patch_changes_the_members_it_sends_and_null_clears_a_name()
    {
        await using var cleanup = _consumer.Cleanup();
        var id = cleanup.User(await CreateAsync(Consumer.NewEmail(), language: "fr"));
        var email = Consumer.NewEmail();

        using var response = await _consumer.AdminAsync(HttpMethod.Patch, $"users/{id}",
            Consumer.MergePatch($"{{\"email\":\"{email}\",\"firstName\":\"Grace\",\"lastName\":null}}"));

        var user = await Consumer.JsonAsync(response, HttpStatusCode.OK);
        Assert.Equal((email, "Grace", "", "fr"), (user.GetProperty("email").GetString(), user.GetProperty("firstName").GetString(),
            user.GetProperty("lastName").GetString(), user.GetProperty("language").GetString()));
        Assert.False(user.GetProperty("emailVerified").GetBoolean());
    }

    [Fact]
    public async Task A_disabled_user_gets_no_link_until_enabled()
    {
        await using var cleanup = _consumer.Cleanup();
        var id = cleanup.User(await CreateAsync(Consumer.NewEmail()));
        var invitation = new { actions = new[] { "verify_email", "set_password" } };

        Consumer.NoContent(await _consumer.AdminAsync(HttpMethod.Post, $"users/{id}/disable"));
        var disabled = await Consumer.JsonAsync(await _consumer.AdminAsync(HttpMethod.Get, $"users/{id}"), HttpStatusCode.OK);
        await Consumer.ProblemAsync(await _consumer.AdminAsync(HttpMethod.Post, $"users/{id}/action-email", invitation),
            HttpStatusCode.Conflict, "user.disabled");
        Consumer.NoContent(await _consumer.AdminAsync(HttpMethod.Post, $"users/{id}/enable"));
        var enabled = await Consumer.JsonAsync(await _consumer.AdminAsync(HttpMethod.Get, $"users/{id}"), HttpStatusCode.OK);

        Assert.Equal("disabled", disabled.GetProperty("status").GetString());
        Assert.Equal(JsonValueKind.String, disabled.GetProperty("disabledAt").ValueKind);
        Assert.Equal("invited", enabled.GetProperty("status").GetString());
        Consumer.NoContent(await _consumer.AdminAsync(HttpMethod.Post, $"users/{id}/action-email", invitation));
    }

    [Fact]
    public async Task A_user_s_sessions_are_listed_and_ended()
    {
        await using var cleanup = _consumer.Cleanup();
        var id = cleanup.User(await CreateAsync(Consumer.NewEmail()));

        using var sessions = await _consumer.AdminAsync(HttpMethod.Get, $"users/{id}/sessions");
        using var ended = await _consumer.AdminAsync(HttpMethod.Post, $"users/{id}/sessions/end");

        Assert.Empty(Consumer.Items(await Consumer.JsonAsync(sessions, HttpStatusCode.OK)));
        Consumer.NoContent(ended);
    }

    [Theory]
    [InlineData("verify_email", "set_password")]
    [InlineData("set_password")]
    [InlineData("verify_email")]
    public async Task A_link_is_sent_for_each_kind_of_action(params string[] actions)
    {
        await using var cleanup = _consumer.Cleanup();
        var id = cleanup.User(await CreateAsync(Consumer.NewEmail()));

        using var response = await _consumer.AdminAsync(HttpMethod.Post, $"users/{id}/action-email",
            new { actions, lifetimeSeconds = 3600 });

        Consumer.NoContent(response);
    }

    [Fact]
    public async Task An_unknown_action_is_refused()
    {
        await using var cleanup = _consumer.Cleanup();
        var id = cleanup.User(await CreateAsync(Consumer.NewEmail()));

        using var response = await _consumer.AdminAsync(HttpMethod.Post, $"users/{id}/action-email", new { actions = new[] { "update_profile" } });

        await Consumer.ProblemAsync(response, HttpStatusCode.BadRequest, "validation_failed");
    }

    [Fact]
    public async Task An_erased_user_is_gone_their_id_stays_taken_and_their_address_is_free()
    {
        await using var cleanup = _consumer.Cleanup();
        var email = Consumer.NewEmail();
        var id = cleanup.User(await CreateAsync(email));

        using var erased = await _consumer.AdminAsync(HttpMethod.Delete, $"users/{id}");
        using var read = await _consumer.AdminAsync(HttpMethod.Get, $"users/{id}");
        using var again = await _consumer.AdminAsync(HttpMethod.Delete, $"users/{id}");
        using var sameId = await _consumer.AdminAsync(HttpMethod.Post, "users", new { email = Consumer.NewEmail(), id });
        using var sameAddress = await _consumer.AdminAsync(HttpMethod.Post, "users", new { email });

        Consumer.NoContent(erased);
        await Consumer.ProblemAsync(read, HttpStatusCode.NotFound, "user.not_found");
        await Consumer.ProblemAsync(again, HttpStatusCode.NotFound, "user.not_found");
        await Consumer.ProblemAsync(sameId, HttpStatusCode.Conflict, "user.id_taken");
        var newcomer = cleanup.User((await Consumer.JsonAsync(sameAddress, HttpStatusCode.Created)).GetProperty("id").GetGuid());
        Assert.NotEqual(id, newcomer);
    }

    [Fact]
    public async Task An_unknown_user_answers_404()
    {
        using var read = await _consumer.AdminAsync(HttpMethod.Get, $"users/{Guid.CreateVersion7()}");
        using var disabled = await _consumer.AdminAsync(HttpMethod.Post, $"users/{Guid.CreateVersion7()}/disable");
        using var reset = await _consumer.AdminAsync(HttpMethod.Post, $"users/{Guid.CreateVersion7()}/mfa/reset");

        await Consumer.ProblemAsync(read, HttpStatusCode.NotFound, "user.not_found");
        await Consumer.ProblemAsync(disabled, HttpStatusCode.NotFound, "user.not_found");
        await Consumer.ProblemAsync(reset, HttpStatusCode.NotFound, "user.not_found");
    }

    [Theory]
    [InlineData("{\"email\":\"not an address\"}")]
    [InlineData("{\"email\":\"someone@example.test\",\"nickname\":\"unknown member\"}")]
    [InlineData("{\"firstName\":\"no address\"}")]
    [InlineData("not json")]
    public async Task An_invalid_user_is_refused(string json)
    {
        using var response = await _consumer.AdminAsync(HttpMethod.Post, "users", json);

        await Consumer.ProblemAsync(response, HttpStatusCode.BadRequest, "validation_failed");
    }

    private async Task<Guid> CreateAsync(string email, string? language = null)
    {
        using var response = await _consumer.AdminAsync(HttpMethod.Post, "users", new { email, language });
        return (await Consumer.JsonAsync(response, HttpStatusCode.Created)).GetProperty("id").GetGuid();
    }

    private static List<Guid> Ids(JsonElement list) => [.. Consumer.Items(list).Select(item => item.GetProperty("id").GetGuid())];
}
