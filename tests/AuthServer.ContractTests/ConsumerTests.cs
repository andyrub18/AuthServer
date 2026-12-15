namespace AuthServer.ContractTests;

/// <summary>The suite's own rule: a failure message never shows a token or a secret (CLAUDE.md, rule 7), even against a remote server.</summary>
public sealed class ConsumerTests
{
    [Fact]
    public void A_body_shown_in_a_failure_hides_tokens_and_secrets()
    {
        const string body = """
            {"access_token":"eyJhbGciOi.payload.signature","token_type":"Bearer","refresh_token":"r-123","id_token":"i-456",
             "clientId":"app","clientSecret":"s3cret-value","client_secret": "form-secret","token":"t-789"}
            """;

        var shown = Consumer.Shown(body);

        foreach (var secret in new[] { "eyJhbGciOi", "r-123", "i-456", "s3cret-value", "form-secret", "t-789" })
            Assert.DoesNotContain(secret, shown, StringComparison.Ordinal);
        Assert.Contains("\"clientId\":\"app\"", shown, StringComparison.Ordinal);
        Assert.Contains("\"token_type\":\"Bearer\"", shown, StringComparison.Ordinal);
    }

    [Fact]
    public void Credentials_never_print_their_secret()
    {
        var credentials = new Hosting.ContractCredentials("contract-suite", "s3cret-value");

        Assert.DoesNotContain("s3cret-value", credentials.ToString(), StringComparison.Ordinal);
        Assert.Contains("contract-suite", credentials.ToString(), StringComparison.Ordinal);
    }
}
