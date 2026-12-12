using AuthServer.Core.Users;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace AuthServer.AspNetCore.Identity;

/// <summary>Identity's sign-in manager, signing users into the server's own cookie scheme instead of Identity's default one.</summary>
public sealed class AuthServerSignInManager : SignInManager<User>
{
    public AuthServerSignInManager(
        UserManager<User> userManager,
        IHttpContextAccessor contextAccessor,
        IUserClaimsPrincipalFactory<User> claimsFactory,
        IOptions<IdentityOptions> optionsAccessor,
        ILogger<SignInManager<User>> logger,
        IAuthenticationSchemeProvider schemes,
        IUserConfirmation<User> confirmation)
        : base(userManager, contextAccessor, claimsFactory, optionsAccessor, logger, schemes, confirmation)
    {
        AuthenticationScheme = AuthServerDefaults.AuthenticationScheme;
    }

    /// <summary>Whether the user may sign in now: email confirmed and not locked out.</summary>
    public async Task<bool> IsAllowedAsync(User user) =>
        await CanSignInAsync(user) && !await UserManager.IsLockedOutAsync(user);
}
