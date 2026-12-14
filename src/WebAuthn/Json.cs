using System.Buffers.Text;
using System.Text.Json;

namespace WebAuthn;

/// <summary>CollectedClientData (WebAuthn §5.8.1): what the browser says about the ceremony.</summary>
public sealed record ClientData(string Type, byte[] Challenge, string Origin, bool CrossOrigin, string? TopOrigin)
{
    public static ClientData Parse(byte[] json)
    {
        try
        {
            using var doc = JsonDocument.Parse(json);
            var root = doc.RootElement;
            return new ClientData(
                root.GetProperty("type").GetString() ?? "",
                B64.Decode(root.GetProperty("challenge").GetString()),
                root.GetProperty("origin").GetString() ?? "",
                root.TryGetProperty("crossOrigin", out var co) && co.ValueKind == JsonValueKind.True,
                root.TryGetProperty("topOrigin", out var top) ? top.GetString() : null);
        }
        catch (Exception e) when (e is JsonException or KeyNotFoundException or InvalidOperationException)
        {
            throw new WebAuthnException("clientDataJSON is malformed.", e);
        }
    }
}

/// <summary>
/// A PublicKeyCredential as serialized by the browser's <c>credential.toJSON()</c>
/// (RegistrationResponseJSON / AuthenticationResponseJSON). All binary values are base64url.
/// </summary>
public sealed record CredentialResponse
{
    public required byte[] Id { get; init; }
    public required byte[] ClientDataJson { get; init; }

    // Registration
    public byte[]? AttestationObject { get; init; }
    public string[] Transports { get; init; } = [];

    // Authentication
    public byte[]? AuthenticatorData { get; init; }
    public byte[]? Signature { get; init; }
    public byte[]? UserHandle { get; init; }

    public static CredentialResponse Parse(string json)
    {
        try
        {
            using var doc = JsonDocument.Parse(json);
            var root = doc.RootElement;
            if (root.GetProperty("type").GetString() != "public-key")
                throw new WebAuthnException("Credential type must be \"public-key\".");

            var id = B64.Decode(root.GetProperty("id").GetString());
            var rawId = B64.Decode(root.GetProperty("rawId").GetString());
            if (!id.AsSpan().SequenceEqual(rawId)) throw new WebAuthnException("id and rawId differ.");

            var r = root.GetProperty("response");
            return new CredentialResponse
            {
                Id = id,
                ClientDataJson = B64.Decode(r.GetProperty("clientDataJSON").GetString()),
                AttestationObject = Optional(r, "attestationObject"),
                Transports = r.TryGetProperty("transports", out var t) && t.ValueKind == JsonValueKind.Array
                    ? t.EnumerateArray().Select(x => x.GetString()).OfType<string>().ToArray()
                    : [],
                AuthenticatorData = Optional(r, "authenticatorData"),
                Signature = Optional(r, "signature"),
                UserHandle = Optional(r, "userHandle"),
            };
        }
        catch (Exception e) when (e is JsonException or KeyNotFoundException or InvalidOperationException)
        {
            throw new WebAuthnException("The credential JSON is malformed.", e);
        }

        static byte[]? Optional(JsonElement e, string name) =>
            e.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String ? B64.Decode(v.GetString()) : null;
    }
}

internal static class B64
{
    public static byte[] Decode(string? value)
    {
        if (value is null) throw new WebAuthnException("Missing base64url value.");
        try { return Base64Url.DecodeFromChars(value); }
        catch (FormatException e) { throw new WebAuthnException("Invalid base64url value.", e); }
    }

    public static string Encode(ReadOnlySpan<byte> bytes) => Base64Url.EncodeToString(bytes);
}
