using System.Collections.Concurrent;
using System.Security.Cryptography.X509Certificates;
using WebAuthn;

namespace YubiKeyServer;

/// <summary>The validation policy, bound to the "WebAuthn" configuration section.</summary>
public sealed class ServerSettings
{
    /// <summary>RP ID (domain). Empty: the host name of the request, which is fine for localhost only.</summary>
    public string RpId { get; set; } = "";
    public string RpName { get; set; } = "YubiKey validation";
    /// <summary>Allowed origins. Empty: the origin of the request (localhost only, see README).</summary>
    public List<string> Origins { get; set; } = [];
    /// <summary>COSE algorithm names or numbers, in order of preference. Empty: ES256, EdDSA (elliptic curves only).</summary>
    public List<string> Algorithms { get; set; } = [];
    public string UserVerification { get; set; } = "preferred";
    public string Attestation { get; set; } = "direct";
    public string? AuthenticatorAttachment { get; set; } = "cross-platform";
    /// <summary>Reject keys whose attestation does not chain to <see cref="TrustAnchorFiles"/>.</summary>
    public bool RequireTrustedAttestation { get; set; } = true;
    /// <summary>PEM files, relative to the application folder.</summary>
    public List<string> TrustAnchorFiles { get; set; } = [];
    public List<string> IntermediateFiles { get; set; } = [];
    /// <summary>Allow only these models (AAGUIDs). Empty: any model with a trusted attestation.</summary>
    public List<Guid> AllowedAaguids { get; set; } = [];

    public static IReadOnlyList<int> DefaultAlgorithms { get; } = [CoseAlgorithm.ES256, CoseAlgorithm.EdDSA];

    public IReadOnlyList<int> ParsedAlgorithms() =>
        Algorithms.Count > 0 ? Algorithms.Select(CoseAlgorithm.Parse).ToArray() : DefaultAlgorithms;
}

/// <summary>Loads PEM bundles once and caches them.</summary>
public sealed class CertificateFiles
{
    private readonly ConcurrentDictionary<string, X509Certificate2Collection> _cache = new();

    public X509Certificate2Collection Load(IEnumerable<string> files)
    {
        var result = new X509Certificate2Collection();
        foreach (var file in files)
        {
            var path = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, file));
            result.AddRange(_cache.GetOrAdd(path, p =>
            {
                var bundle = new X509Certificate2Collection();
                bundle.ImportFromPemFile(p);
                return bundle;
            }));
        }
        return result;
    }
}
