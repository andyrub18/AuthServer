using Microsoft.AspNetCore.Identity;

namespace AuthServer.Core.Users;

/// <summary>A person who can sign in.</summary>
public class User : IdentityUser<Guid>
{
    public User() => Id = Guid.CreateVersion7();

    public string FirstName { get; set; } = string.Empty;

    public string LastName { get; set; } = string.Empty;

    public DateTimeOffset CreatedAt { get; set; }

    public string FullName => $"{FirstName} {LastName}".Trim();
}
