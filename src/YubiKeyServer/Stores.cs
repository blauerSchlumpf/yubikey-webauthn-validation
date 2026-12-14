using System.Collections.Concurrent;
using System.Security.Cryptography;
using WebAuthn;

namespace YubiKeyServer;

public sealed class User
{
    public required string Name { get; init; }
    /// <summary>Random user handle: the authenticator never sees the user name as ID.</summary>
    public required byte[] Handle { get; init; }
    public List<SavedCredential> Credentials { get; } = [];
}

public sealed class SavedCredential
{
    public required RegisteredCredential Registered { get; init; }
    public uint SignCount { get; set; }
    public DateTimeOffset? LastUsed { get; set; }
}

/// <summary>Users and their keys, in memory. A real server would persist this.</summary>
public sealed class UserStore
{
    private readonly ConcurrentDictionary<string, User> _users = new(StringComparer.OrdinalIgnoreCase);

    public User GetOrCreate(string name) =>
        _users.GetOrAdd(name, n => new User { Name = n, Handle = RandomNumberGenerator.GetBytes(16) });

    public User? Find(string name) => _users.GetValueOrDefault(name);

    public (User User, SavedCredential Credential)? FindCredential(byte[] credentialId)
    {
        foreach (var user in _users.Values)
            lock (user)
                foreach (var c in user.Credentials)
                    if (c.Registered.CredentialId.AsSpan().SequenceEqual(credentialId)) return (user, c);
        return null;
    }
}

/// <summary>
/// Server-side state between "options" and "response". Each entry can be taken only once and expires, so a
/// captured response cannot be replayed. In memory: use a shared cache when running several instances.
/// </summary>
public sealed class CeremonyStore(TimeProvider time)
{
    private readonly ConcurrentDictionary<string, (object State, DateTimeOffset ExpiresAt)> _entries = new();

    public string Put(object state, TimeSpan lifetime)
    {
        var now = time.GetUtcNow();
        foreach (var (key, entry) in _entries)
            if (entry.ExpiresAt < now) _entries.TryRemove(key, out _);

        var id = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(16));
        _entries[id] = (state, now + lifetime);
        return id;
    }

    public T? Take<T>(string? id) where T : class
    {
        if (id is null || !_entries.TryRemove(id, out var entry)) return null;
        return entry.ExpiresAt >= time.GetUtcNow() ? entry.State as T : null;
    }
}
