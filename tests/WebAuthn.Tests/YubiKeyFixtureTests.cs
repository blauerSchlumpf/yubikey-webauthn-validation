using System.Buffers.Text;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json.Nodes;
using Xunit.Abstractions;

namespace WebAuthn.Tests;

/// <summary>
/// Replays registrations and sign-ins recorded from real YubiKeys (Fixtures/YubiKey/*.json, recorded with the
/// capture page of src/YubiKeyServer) against the real Yubico FIDO roots. Unlike the software authenticator tests,
/// this checks the verification code against genuine hardware output and Yubico's actual certificate chain.
/// </summary>
public class YubiKeyFixtureTests(ITestOutputHelper output)
{
    private const string NoFixtures = "(no fixtures recorded yet)";
    private static readonly string FixtureDir = Path.Combine(AppContext.BaseDirectory, "Fixtures", "YubiKey");

    public static TheoryData<string> Fixtures()
    {
        var files = Directory.Exists(FixtureDir)
            ? Directory.GetFiles(FixtureDir, "*.json").Select(Path.GetFileName).OfType<string>().Order().ToArray()
            : [];
        var data = new TheoryData<string>();
        foreach (var f in files) data.Add(f);
        if (files.Length == 0) data.Add(NoFixtures); // xUnit fails a theory without data
        return data;
    }

    private static RecordedCeremony Load(string file) =>
        RecordedCeremony.Load(Path.Combine(FixtureDir, file), Pem("yubico-fido-roots.pem"), Pem("yubico-fido-intermediates.pem"));

    private static X509Certificate2Collection Pem(string name)
    {
        var certs = new X509Certificate2Collection();
        certs.ImportFromPemFile(Path.Combine(AppContext.BaseDirectory, "Attestation", name));
        return certs;
    }

    private bool Skip(string file)
    {
        if (file != NoFixtures) return false;
        output.WriteLine("No real YubiKey recordings yet. See tests/WebAuthn.Tests/Fixtures/YubiKey/README.md.");
        return true;
    }

    [Theory]
    [MemberData(nameof(Fixtures))]
    public void Real_key_registers_with_trusted_Yubico_attestation_and_signs_in(string file)
    {
        if (Skip(file)) return;
        var f = Load(file);

        var (registered, signedIn) = f.Replay();
        output.WriteLine($"{registered.AttestationFormat}, {CoseAlgorithm.Name(registered.Algorithm)}, AAGUID {registered.Aaguid}");
        output.WriteLine($"Attestation certificate: {registered.AttestationCertificate?.Subject}");
        output.WriteLine($"Issued by: {registered.AttestationCertificate?.Issuer}");
        output.WriteLine($"Sign-in OK, counter {registered.SignCount} -> {signedIn.SignCount}, UV {signedIn.IsUserVerified}");

        Assert.True(registered.AttestationTrusted, "The attestation does not chain to a Yubico root (did the browser strip it?).");
        Assert.Equal(f.Expected["algorithm"]!.GetValue<string>(), CoseAlgorithm.Name(registered.Algorithm));
        Assert.Equal(Guid.Parse(f.Expected["aaguid"]!.GetValue<string>()), registered.Aaguid);
        Assert.Equal(f.Expected["attestationFormat"]!.GetValue<string>(), registered.AttestationFormat);
        Assert.Equal(f.Expected["assertionSignCount"]!.GetValue<uint>(), signedIn.SignCount);
        Assert.True(CoseKey.Decode(registered.PublicKey).IsEllipticCurve);
    }

    [Theory]
    [MemberData(nameof(Fixtures))]
    public void Real_key_passes_the_model_allowlist_for_its_own_AAGUID_only(string file)
    {
        if (Skip(file)) return;
        var f = Load(file);
        var aaguid = Guid.Parse(f.Expected["aaguid"]!.GetValue<string>());

        f.With(aaguids: new HashSet<Guid> { aaguid }).Replay();

        var ex = Assert.Throws<WebAuthnException>(() => f.With(aaguids: new HashSet<Guid> { Guid.NewGuid() }).Replay());
        Assert.Contains("not allowed", ex.Message);
    }

    [Theory]
    [MemberData(nameof(Fixtures))]
    public void Real_key_is_not_trusted_without_the_Yubico_roots(string file)
    {
        if (Skip(file)) return;
        var ex = Assert.Throws<WebAuthnException>(() => Load(file).With(anchors: [new TestAttestationCa("Not Yubico").Root]).Replay());
        Assert.Contains("not trusted", ex.Message);
    }

    [Theory]
    [MemberData(nameof(Fixtures))]
    public void Real_responses_are_bound_to_origin_challenge_and_signature(string file)
    {
        if (Skip(file)) return;
        var f = Load(file);
        var rp = f.RelyingParty();
        var registered = rp.CompleteRegistration(f.RegistrationResponse, f.RegistrationState);
        var stored = f.Stored(registered);

        // The same responses presented to a server with another origin (phishing site).
        var ex = Assert.Throws<WebAuthnException>(() => f.With(origin: "https://login.examp1e.com").Replay());
        Assert.Contains("Origin", ex.Message);

        // Replaying the sign-in against a new challenge.
        var fresh = f.AssertionState(registered.CredentialId) with { Challenge = new byte[32] };
        ex = Assert.Throws<WebAuthnException>(() => rp.CompleteAssertion(CredentialResponse.Parse(f.AssertionResponse), fresh, stored));
        Assert.Contains("challenge", ex.Message);

        // One flipped bit in the hardware signature.
        var node = JsonNode.Parse(f.AssertionResponse)!;
        var sig = Base64Url.DecodeFromChars(node["response"]!["signature"]!.GetValue<string>());
        sig[^1] ^= 0x01;
        node["response"]!["signature"] = Base64Url.EncodeToString(sig);
        ex = Assert.Throws<WebAuthnException>(() => rp.CompleteAssertion(CredentialResponse.Parse(node.ToJsonString()), f.AssertionState(registered.CredentialId), stored));
        Assert.Contains("signature is invalid", ex.Message);
    }
}
