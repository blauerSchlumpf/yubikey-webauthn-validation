using System.Security.Cryptography.X509Certificates;

namespace WebAuthn;

/// <summary>Any verification failure. The message is safe to log; show users a generic text.</summary>
public sealed class WebAuthnException(string message, Exception? inner = null) : Exception(message, inner);

/// <summary>The account a credential is created for. <see cref="Id"/> becomes the user handle (max 64 bytes, no PII).</summary>
public sealed record UserEntity(byte[] Id, string Name, string DisplayName);

/// <summary>Server-side state of a registration ceremony. Store it (server-side!) between options and response.</summary>
public sealed record RegistrationState(
    byte[] Challenge,
    byte[] UserHandle,
    DateTimeOffset ExpiresAt);

/// <summary>
/// Server-side state of an authentication ceremony. <see cref="UserHandle"/> is set when the user is already
/// known (second factor); null means "any discoverable credential" (passwordless).
/// </summary>
public sealed record AssertionState(
    byte[] Challenge,
    byte[]? UserHandle,
    byte[][] AllowedCredentialIds,
    DateTimeOffset ExpiresAt);

public enum AttestationType
{
    /// <summary>No attestation statement ("none" format, or a format this library does not verify).</summary>
    None,
    /// <summary>Signed with the credential key itself. Proves nothing about the model.</summary>
    Self,
    /// <summary>Signed with an attestation certificate (x5c).</summary>
    Basic,
}

/// <summary>A credential that passed registration. Persist all of it; the caller must check that the ID is not taken yet.</summary>
public sealed record RegisteredCredential
{
    public required byte[] CredentialId { get; init; }
    /// <summary>The COSE_Key exactly as the authenticator sent it. Pass it back in <see cref="StoredCredential"/>.</summary>
    public required byte[] PublicKey { get; init; }
    public required int Algorithm { get; init; }
    public required uint SignCount { get; init; }
    public required Guid Aaguid { get; init; }
    public required string[] Transports { get; init; }
    public required bool IsUserVerified { get; init; }
    public required bool IsBackupEligible { get; init; }
    public required bool IsBackedUp { get; init; }
    public required string AttestationFormat { get; init; }
    public required AttestationType AttestationType { get; init; }
    /// <summary>True if the attestation certificate chained to one of the configured trust anchors.</summary>
    public required bool AttestationTrusted { get; init; }
    /// <summary>The attestation certificate (x5c[0]), if any. Its subject usually names the vendor and model.</summary>
    public X509Certificate2? AttestationCertificate { get; init; }
    public required byte[] AttestationObject { get; init; }
    public required byte[] ClientDataJson { get; init; }
}

/// <summary>What the relying party stored at registration, needed to verify an assertion.</summary>
public sealed record StoredCredential(
    byte[] CredentialId,
    byte[] PublicKey,
    byte[] UserHandle,
    uint SignCount,
    bool IsBackupEligible);

/// <summary>A verified assertion. Persist <see cref="SignCount"/> and <see cref="IsBackedUp"/>.</summary>
public sealed record AssertionResult(
    byte[] CredentialId,
    byte[] UserHandle,
    uint SignCount,
    bool IsUserVerified,
    bool IsBackedUp);
