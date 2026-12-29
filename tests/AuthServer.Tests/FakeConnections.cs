using AuthServer.Core.Connections;

namespace AuthServer.Tests;

/// <summary>A tenant's connections, in memory.</summary>
internal sealed class FakeConnections : IConnectionStore
{
    public List<Connection> All { get; } = [];

    public string? Secret { get; private set; }

    public Task<IReadOnlyList<ConnectionDetails>> ListAsync(CancellationToken cancellationToken = default) =>
        Task.FromResult<IReadOnlyList<ConnectionDetails>>([.. All.Select(connection => connection.ToDetails())]);

    public Task<ConnectionDetails?> FindAsync(Guid id, CancellationToken cancellationToken = default) =>
        Task.FromResult(All.Find(connection => connection.Id == id)?.ToDetails());

    public Task<string?> FindSecretAsync(Guid id, CancellationToken cancellationToken = default) => Task.FromResult(Secret);

    public Task<Guid?> FindRequiredForAsync(string domain, CancellationToken cancellationToken = default) =>
        Task.FromResult(
            All.Find(connection => connection is { Enabled: true, Required: true } && connection.Domains.Exists(its => its.Domain == domain))?.Id);

    public Task<ConnectionSave> AddAsync(Connection connection, string? secret, int most, CancellationToken cancellationToken = default)
    {
        All.Add(connection);
        Secret = secret;
        return Task.FromResult(ConnectionSave.Saved);
    }

    public Task<ConnectionSave> ChangeAsync(Guid id, Func<Connection, bool> change, string? secret, CancellationToken cancellationToken = default)
    {
        change(All.Single(connection => connection.Id == id));
        Secret = secret ?? Secret;
        return Task.FromResult(ConnectionSave.Saved);
    }

    public Task<int?> DeleteAsync(Guid id, CancellationToken cancellationToken = default) => Task.FromResult<int?>(0);
}
