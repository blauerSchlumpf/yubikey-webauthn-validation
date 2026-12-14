using System.Buffers.Binary;
using System.Formats.Cbor;

namespace WebAuthn;

/// <summary>
/// The authenticator data structure (WebAuthn §6.1):
/// <code>
/// rpIdHash (32) | flags (1) | signCount (4, big-endian) | [attestedCredentialData] | [extensions (CBOR map)]
/// attestedCredentialData = aaguid (16) | credentialIdLength (2, big-endian) | credentialId | credentialPublicKey (COSE_Key)
/// </code>
/// </summary>
public sealed class AuthenticatorData
{
    [Flags]
    public enum AuthenticatorFlags : byte
    {
        UserPresent = 0x01,
        UserVerified = 0x04,
        BackupEligible = 0x08,
        BackedUp = 0x10,
        AttestedCredentialData = 0x40,
        ExtensionData = 0x80,
    }

    public required byte[] Raw { get; init; }
    public required byte[] RpIdHash { get; init; }
    public required AuthenticatorFlags Flags { get; init; }
    public required uint SignCount { get; init; }

    public Guid? Aaguid { get; init; }
    public byte[]? CredentialId { get; init; }
    public CoseKey? CredentialPublicKey { get; init; }

    public bool UserPresent => Flags.HasFlag(AuthenticatorFlags.UserPresent);
    public bool UserVerified => Flags.HasFlag(AuthenticatorFlags.UserVerified);
    public bool BackupEligible => Flags.HasFlag(AuthenticatorFlags.BackupEligible);
    public bool BackedUp => Flags.HasFlag(AuthenticatorFlags.BackedUp);

    private const int MinLength = 32 + 1 + 4;
    private const int MaxCredentialIdLength = 1023; // WebAuthn §5.8.3 / step 7.1.23

    public static AuthenticatorData Parse(byte[] data)
    {
        if (data.Length < MinLength) throw new WebAuthnException("Authenticator data is too short.");

        var span = data.AsSpan();
        var flags = (AuthenticatorFlags)span[32];
        var signCount = BinaryPrimitives.ReadUInt32BigEndian(span[33..37]);
        var offset = MinLength;

        Guid? aaguid = null;
        byte[]? credentialId = null;
        CoseKey? key = null;

        if (flags.HasFlag(AuthenticatorFlags.AttestedCredentialData))
        {
            if (data.Length < offset + 18) throw new WebAuthnException("Attested credential data is truncated.");
            aaguid = new Guid(span.Slice(offset, 16), bigEndian: true);
            offset += 16;
            int idLength = BinaryPrimitives.ReadUInt16BigEndian(span.Slice(offset, 2));
            offset += 2;
            if (idLength > MaxCredentialIdLength) throw new WebAuthnException("Credential ID is too long.");
            if (data.Length < offset + idLength) throw new WebAuthnException("Credential ID is truncated.");
            credentialId = span.Slice(offset, idLength).ToArray();
            offset += idLength;

            key = CoseKey.Decode(data.AsMemory(offset), out var keyLength);
            offset += keyLength;
        }

        if (flags.HasFlag(AuthenticatorFlags.ExtensionData))
        {
            // We do not process extensions, but they must be a well-formed CBOR map.
            try
            {
                var reader = new CborReader(data.AsMemory(offset), CborConformanceMode.Lax, allowMultipleRootLevelValues: true);
                if (reader.PeekState() != CborReaderState.StartMap) throw new WebAuthnException("Extension data is not a CBOR map.");
                reader.SkipValue();
                offset = data.Length - reader.BytesRemaining;
            }
            catch (CborContentException e)
            {
                throw new WebAuthnException("Extension data is not valid CBOR.", e);
            }
        }

        if (offset != data.Length) throw new WebAuthnException("Authenticator data has trailing bytes.");

        return new AuthenticatorData
        {
            Raw = data,
            RpIdHash = span[..32].ToArray(),
            Flags = flags,
            SignCount = signCount,
            Aaguid = aaguid,
            CredentialId = credentialId,
            CredentialPublicKey = key,
        };
    }
}
