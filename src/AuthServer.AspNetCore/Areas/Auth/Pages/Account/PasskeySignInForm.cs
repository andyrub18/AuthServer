namespace AuthServer.AspNetCore.Areas.Auth.Pages.Account;

/// <summary>What <c>_PasskeySignIn.cshtml</c> draws (ADR-0026).</summary>
/// <param name="ReturnUrl">Where the page goes once signed in: the page checks that it's local.</param>
/// <param name="OnSignInPage">
/// The sign-in page, whose email field offers passkeys too and whose "Keep me signed in" applies; otherwise the second step.
/// </param>
/// <param name="OnlyWay">The page has nothing else to offer: its button is the page's main one.</param>
internal sealed record PasskeySignInForm(string? ReturnUrl, bool OnSignInPage, bool OnlyWay = false);
