using System.Security.Cryptography.X509Certificates;

namespace WebAuthn;

/// <summary>Relying-party configuration. Values in quotes are the WebAuthn JSON enum strings.</summary>
public sealed class WebAuthnOptions
{
    /// <summary>The RP ID: a registrable domain, e.g. "example.com" or "localhost". Credentials are bound to it.</summary>
    public required string RpId { get; init; }

    public string RpName { get; init; } = "";

    /// <summary>Exact origins (scheme://host[:port]) that may run the ceremony, e.g. "https://login.example.com".</summary>
    public required IReadOnlyCollection<string> Origins { get; init; }

    /// <summary>"required", "preferred" or "discouraged". "required" enforces the key's PIN / biometric.</summary>
    public string UserVerification { get; init; } = "preferred";

    /// <summary>"required" (discoverable credential, needed for passwordless), "preferred" or "discouraged".</summary>
    public string ResidentKey { get; init; } = "preferred";

    /// <summary>null (any), "cross-platform" (roaming keys such as a YubiKey) or "platform" (Windows Hello, Touch ID).</summary>
    public string? AuthenticatorAttachment { get; init; }

    /// <summary>"none" or "direct". Use "direct" to receive the authenticator's attestation certificate.</summary>
    public string Attestation { get; init; } = "none";

    /// <summary>
    /// COSE algorithms offered, in order of preference; the authenticator picks the first one it supports.
    /// Registrations with other algorithms are rejected, and so are sign-ins with credentials whose algorithm was
    /// removed from this list later. YubiKeys support ES256 and, from firmware 5.2, EdDSA (Ed25519).
    /// Use <see cref="CoseAlgorithm.EllipticCurve"/> to allow elliptic-curve keys only.
    /// </summary>
    public IReadOnlyList<int> Algorithms { get; init; } = DefaultAlgorithms;

    public static IReadOnlyList<int> DefaultAlgorithms { get; } = [CoseAlgorithm.ES256, CoseAlgorithm.EdDSA, CoseAlgorithm.RS256];

    /// <summary>
    /// Reject registrations whose attestation does not chain to one of <see cref="TrustAnchors"/>.
    /// Requires <see cref="Attestation"/> = "direct". This is what proves "this is a real YubiKey".
    /// </summary>
    public bool RequireTrustedAttestation { get; init; }

    /// <summary>Root certificates of authenticator vendors (e.g. the Yubico FIDO roots).</summary>
    public X509Certificate2Collection TrustAnchors { get; init; } = [];

    /// <summary>Optional intermediate CA certificates used to build the chain if the authenticator omits them.</summary>
    public X509Certificate2Collection Intermediates { get; init; } = [];

    /// <summary>
    /// If not empty, only these authenticator models (AAGUIDs) can be registered. Only meaningful together with
    /// a trusted attestation, because an unattested AAGUID is just a claim of the client; so a non-empty list also
    /// requires the attestation to be trusted.
    /// </summary>
    public IReadOnlySet<Guid> AllowedAaguids { get; init; } = new HashSet<Guid>();

    /// <summary>How long a challenge is valid. Also sent to the browser as the ceremony timeout.</summary>
    public TimeSpan Timeout { get; init; } = TimeSpan.FromMinutes(5);

    public int ChallengeSize { get; init; } = 32;

    /// <summary>
    /// If the stored and the new signature counter are not both 0, the new one must be greater.
    /// A smaller or equal value suggests a cloned authenticator, and the assertion is rejected.
    /// </summary>
    public bool RejectSignCountRegression { get; init; } = true;
}

public static class CoseAlgorithm
{
    public const int ES256 = -7;
    public const int ES384 = -35;
    public const int ES512 = -36;
    public const int EdDSA = -8;   // Ed25519 only; verified by our own implementation (Ed25519.cs)
    public const int PS256 = -37;
    public const int RS256 = -257;
    public const int RS384 = -258;
    public const int RS512 = -259;

    /// <summary>Elliptic-curve algorithms only (no RSA), in the order a YubiKey-only deployment would offer them.</summary>
    public static IReadOnlyList<int> EllipticCurve { get; } = [ES256, EdDSA, ES384, ES512];

    private static readonly Dictionary<string, int> Names = new(StringComparer.OrdinalIgnoreCase)
    {
        ["ES256"] = ES256, ["ES384"] = ES384, ["ES512"] = ES512, ["EdDSA"] = EdDSA,
        ["PS256"] = PS256, ["RS256"] = RS256, ["RS384"] = RS384, ["RS512"] = RS512,
    };

    /// <summary>Parses a name such as "ES256" or "EdDSA", or a COSE number such as "-7".</summary>
    public static int Parse(string value)
    {
        if (Names.TryGetValue(value.Trim(), out var alg)) return alg;
        if (int.TryParse(value, out alg) && CoseKey.IsSupported(alg)) return alg;
        throw new ArgumentException($"Unknown or unsupported COSE algorithm \"{value}\".", nameof(value));
    }

    public static string Name(int alg) => Names.FirstOrDefault(n => n.Value == alg).Key ?? alg.ToString();
}
