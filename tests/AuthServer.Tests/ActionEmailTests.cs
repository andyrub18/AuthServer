using AuthServer.AspNetCore.Identity;
using AuthServer.Core.ActionTokens;
using AuthServer.Core.Email;
using AuthServer.Core.Tenancy;
using AuthServer.Core.Theming;
using AuthServer.Core.Users;
using Microsoft.AspNetCore.Http;

namespace AuthServer.Tests;

/// <summary>A link and its email stay in one tenant (ADR-0016): the email is composed in the link's tenant.</summary>
public sealed class ActionEmailTests
{
    private static readonly CurrentTenant LinkTenant = new(Guid.NewGuid(), "acme", "Acme", SignUpMode.Closed);

    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    [Fact]
    public async Task A_composer_of_another_tenant_is_refused_before_any_link_is_issued()
    {
        var composer = ComposerOf(new CurrentTenant(Guid.NewGuid(), "other", "Other", SignUpMode.Closed));
        var user = new User { Id = Guid.NewGuid(), Email = "grace@example.test", UserName = "grace@example.test" };
        var sender = new Sender();
        var request = new DefaultHttpContext().Request;

        // No token service: issuing a link, which ends the user's earlier one, would need it. The refusal comes first.
        await Assert.ThrowsAsync<InvalidOperationException>(() => ActionEmail.SendAsync(
            user, LinkTenant, ActionPurpose.Invitation, options: null, actionTokens: null!, composer, sender, request, Cancellation));
        await Assert.ThrowsAsync<InvalidOperationException>(() => ActionEmail.SendEmailChangeAsync(
            user, "new@example.test", LinkTenant, actionTokens: null!, composer, sender, request, Cancellation));
        await Assert.ThrowsAsync<InvalidOperationException>(() => ActionEmail.SendRegistrationAsync(
            user, LinkTenant, actionTokens: null!, composer, sender, request, Cancellation));
        Assert.Equal(0, sender.Sent);
    }

    private static EmailComposer ComposerOf(CurrentTenant tenant)
    {
        var context = new TenantContext();
        context.Use(tenant);
        return new EmailComposer(context, new EmailTemplateTests.FakeTemplateStore(), new EmailTemplateTests.FakeLogoStore(),
            new EmailTemplateTests.FakePublicUrls(), new ThemeCatalog([]));
    }

    private sealed class Sender : IEmailSender
    {
        public int Sent { get; private set; }

        public Task SendAsync(EmailMessage message, CancellationToken cancellationToken = default)
        {
            Sent++;
            return Task.CompletedTask;
        }
    }
}
