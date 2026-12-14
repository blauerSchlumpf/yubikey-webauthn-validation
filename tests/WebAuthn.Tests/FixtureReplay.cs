using System.Buffers.Text;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json.Nodes;

namespace WebAuthn.Tests;

/// <summary>
/// A recorded registration + sign-in (format written by the capture page of src/YubiKeyServer), ready to replay
/// through <see cref="RelyingParty"/>. Shared by the fixture tests and the server tests.
/// </summary>
public sealed record RecordedCeremony(JsonNode Json, WebAuthnOptions Options, ManualTime Time, byte[] UserHandle)
{
    public JsonNode Expected => Json["expected"]!;
    public string RegistrationResponse => Json["registration"]!["response"]!.ToJsonString();
    public string AssertionResponse => Json["assertion"]!["response"]!.ToJsonString();

    public RegistrationState RegistrationState => new(
        Challenge(Json["registration"]!["options"]!), UserHandle, Time.GetUtcNow().AddDays(1));

    public AssertionState AssertionState(byte[] credentialId) => new(
        Challenge(Json["assertion"]!["options"]!), UserHandle, [credentialId], Time.GetUtcNow().AddDays(1));

    public RelyingParty RelyingParty() => new(Options, Time);

    public static RecordedCeremony Load(string path, X509Certificate2Collection trustAnchors, X509Certificate2Collection? intermediates = null)
    {
        var json = JsonNode.Parse(File.ReadAllText(path))!;
        var options = new WebAuthnOptions
        {
            RpId = json["rpId"]!.GetValue<string>(),
            Origins = [json["origin"]!.GetValue<string>()],
            Algorithms = json["algorithms"]!.AsArray().Select(a => a!.GetValue<int>()).ToArray(),
            UserVerification = json["userVerification"]!.GetValue<string>(),
            Attestation = "direct",
            RequireTrustedAttestation = true,
            TrustAnchors = trustAnchors,
            Intermediates = intermediates ?? [],
        };
        // Certificates are checked at the time of recording, so the fixtures keep working after they expire.
        var time = new ManualTime(DateTimeOffset.Parse(json["capturedAt"]!.GetValue<string>()));
        return new RecordedCeremony(json, options, time, Convert.FromBase64String(json["userHandle"]!.GetValue<string>()));
    }

    public RecordedCeremony With(IReadOnlySet<Guid>? aaguids = null, X509Certificate2Collection? anchors = null, string? origin = null) => this with
    {
        Options = new WebAuthnOptions
        {
            RpId = Options.RpId,
            Origins = origin is null ? Options.Origins : [origin],
            Algorithms = Options.Algorithms,
            UserVerification = Options.UserVerification,
            Attestation = Options.Attestation,
            RequireTrustedAttestation = Options.RequireTrustedAttestation,
            TrustAnchors = anchors ?? Options.TrustAnchors,
            Intermediates = Options.Intermediates,
            AllowedAaguids = aaguids ?? Options.AllowedAaguids,
        },
    };

    /// <summary>Registers, then signs in, exactly as at recording time. Throws <see cref="WebAuthnException"/> on failure.</summary>
    public (RegisteredCredential Registered, AssertionResult SignedIn) Replay()
    {
        var rp = RelyingParty();
        var registered = rp.CompleteRegistration(RegistrationResponse, RegistrationState);
        var signedIn = rp.CompleteAssertion(CredentialResponse.Parse(AssertionResponse), AssertionState(registered.CredentialId), Stored(registered));
        return (registered, signedIn);
    }

    public StoredCredential Stored(RegisteredCredential r) => new(r.CredentialId, r.PublicKey, UserHandle, r.SignCount, r.IsBackupEligible);

    private static byte[] Challenge(JsonNode options) => Base64Url.DecodeFromChars(options["challenge"]!.GetValue<string>());
}

public sealed class ManualTime(DateTimeOffset now) : TimeProvider
{
    private DateTimeOffset _now = now;
    public override DateTimeOffset GetUtcNow() => _now;
    public void Advance(TimeSpan by) => _now += by;
}
