using System.Buffers.Text;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json.Nodes;

namespace WebAuthn.Tests;

public class RelyingPartyTests
{
    private const string Origin = "https://login.example.com";
    private const string RpId = "example.com";
    private static readonly byte[] UserHandle = Encoding.UTF8.GetBytes("user-123");

    private static WebAuthnOptions Options(Action<OptionsBuilder>? configure = null)
    {
        var b = new OptionsBuilder();
        configure?.Invoke(b);
        return new WebAuthnOptions
        {
            RpId = RpId,
            Origins = [Origin],
            UserVerification = b.UserVerification,
            Attestation = b.Attestation,
            RequireTrustedAttestation = b.RequireTrusted,
            TrustAnchors = b.Anchors,
            AllowedAaguids = b.Aaguids,
            Algorithms = b.Algorithms,
        };
    }

    private sealed class OptionsBuilder
    {
        public string UserVerification = "preferred";
        public string Attestation = "none";
        public bool RequireTrusted;
        public X509Certificate2Collection Anchors = [];
        public HashSet<Guid> Aaguids = [];
        public IReadOnlyList<int> Algorithms = WebAuthnOptions.DefaultAlgorithms;
    }

    private static (RegisteredCredential, StoredCredential) Register(RelyingParty rp, SoftwareAuthenticator key)
    {
        var (options, state) = rp.BeginRegistration(new UserEntity(UserHandle, "alice", "Alice"), []);
        var registered = rp.CompleteRegistration(key.Create(options), state);
        return (registered, new StoredCredential(registered.CredentialId, registered.PublicKey, UserHandle, registered.SignCount, registered.IsBackupEligible));
    }

    private static AssertionResult SignIn(RelyingParty rp, SoftwareAuthenticator key, StoredCredential stored, byte[]? userHandle = null, Func<string, string>? tamper = null)
    {
        var (options, state) = rp.BeginAssertion(userHandle, userHandle is null ? [] : [stored.CredentialId]);
        var json = key.Get(options);
        return rp.CompleteAssertion(CredentialResponse.Parse(tamper?.Invoke(json) ?? json), state, stored);
    }

    [Fact]
    public void Registers_and_signs_in_passwordless_and_as_second_factor()
    {
        var rp = new RelyingParty(Options());
        var key = new SoftwareAuthenticator(Origin);

        var (registered, stored) = Register(rp, key);
        Assert.Equal(CoseAlgorithm.ES256, registered.Algorithm);
        Assert.Equal(key.Aaguid, registered.Aaguid);
        Assert.Equal(["usb", "nfc"], registered.Transports);
        Assert.False(registered.AttestationTrusted);

        var passwordless = SignIn(rp, key, stored);
        Assert.Equal(1u, passwordless.SignCount);
        Assert.True(passwordless.IsUserVerified);

        var secondFactor = SignIn(rp, key, stored with { SignCount = passwordless.SignCount }, UserHandle);
        Assert.Equal(2u, secondFactor.SignCount);
    }

    [Fact]
    public void Creation_options_contain_what_the_browser_needs()
    {
        var rp = new RelyingParty(Options(o => o.Attestation = "direct"));
        var (json, state) = rp.BeginRegistration(new UserEntity(UserHandle, "alice", "Alice"), [[1, 2, 3]]);
        var options = JsonNode.Parse(json)!;

        Assert.Equal(RpId, options["rp"]!["id"]!.GetValue<string>());
        Assert.Equal(Base64Url.EncodeToString(state.Challenge), options["challenge"]!.GetValue<string>());
        Assert.Equal(Base64Url.EncodeToString(UserHandle), options["user"]!["id"]!.GetValue<string>());
        Assert.Equal("direct", options["attestation"]!.GetValue<string>());
        Assert.Equal("AQID", options["excludeCredentials"]![0]!["id"]!.GetValue<string>());
        Assert.Equal(-7, options["pubKeyCredParams"]![0]!["alg"]!.GetValue<int>());
    }

    [Fact]
    public void Rejects_wrong_origin()
    {
        var rp = new RelyingParty(Options());
        var (options, state) = rp.BeginRegistration(new UserEntity(UserHandle, "a", "A"), []);
        var phishing = new SoftwareAuthenticator("https://login.examp1e.com");
        var ex = Assert.Throws<WebAuthnException>(() => rp.CompleteRegistration(phishing.Create(options), state));
        Assert.Contains("Origin", ex.Message);
    }

    [Fact]
    public void Rejects_wrong_challenge()
    {
        var rp = new RelyingParty(Options());
        var (options, _) = rp.BeginRegistration(new UserEntity(UserHandle, "a", "A"), []);
        var (_, otherState) = rp.BeginRegistration(new UserEntity(UserHandle, "a", "A"), []);
        var ex = Assert.Throws<WebAuthnException>(() => rp.CompleteRegistration(new SoftwareAuthenticator(Origin).Create(options), otherState));
        Assert.Contains("challenge", ex.Message);
    }

    [Fact]
    public void Rejects_expired_challenge()
    {
        var clock = new ManualTime(DateTimeOffset.UtcNow);
        var rp = new RelyingParty(Options(), clock);
        var (options, state) = rp.BeginRegistration(new UserEntity(UserHandle, "a", "A"), []);
        clock.Advance(TimeSpan.FromMinutes(6));
        Assert.Throws<WebAuthnException>(() => rp.CompleteRegistration(new SoftwareAuthenticator(Origin).Create(options), state));
    }

    [Fact]
    public void Rejects_a_credential_scoped_to_another_rp_id()
    {
        var rp = new RelyingParty(Options());
        var (options, state) = rp.BeginRegistration(new UserEntity(UserHandle, "a", "A"), []);
        var node = JsonNode.Parse(options)!;
        node["rp"]!["id"] = "evil.com";
        var ex = Assert.Throws<WebAuthnException>(() => rp.CompleteRegistration(new SoftwareAuthenticator(Origin).Create(node.ToJsonString()), state));
        Assert.Contains("rpIdHash", ex.Message);
    }

    [Fact]
    public void Requires_user_presence_and_if_configured_user_verification()
    {
        var key = new SoftwareAuthenticator(Origin) { UserPresent = false };
        var rp = new RelyingParty(Options());
        var (options, state) = rp.BeginRegistration(new UserEntity(UserHandle, "a", "A"), []);
        Assert.Contains("presence", Assert.Throws<WebAuthnException>(() => rp.CompleteRegistration(key.Create(options), state)).Message);

        key = new SoftwareAuthenticator(Origin) { UserVerified = false };
        rp = new RelyingParty(Options(o => o.UserVerification = "required"));
        (options, state) = rp.BeginRegistration(new UserEntity(UserHandle, "a", "A"), []);
        Assert.Contains("verification", Assert.Throws<WebAuthnException>(() => rp.CompleteRegistration(key.Create(options), state)).Message);
    }

    [Fact]
    public void Rejects_tampered_signature_and_authenticator_data()
    {
        var rp = new RelyingParty(Options());
        var key = new SoftwareAuthenticator(Origin);
        var (_, stored) = Register(rp, key);

        Assert.Throws<WebAuthnException>(() => SignIn(rp, key, stored, tamper: json =>
        {
            var node = JsonNode.Parse(json)!;
            var sig = Base64Url.DecodeFromChars(node["response"]!["signature"]!.GetValue<string>());
            sig[^1] ^= 0x01;
            node["response"]!["signature"] = Base64Url.EncodeToString(sig);
            return node.ToJsonString();
        }));

        key.UserVerified = false;
        Assert.Throws<WebAuthnException>(() => SignIn(rp, key, stored, tamper: json =>
        {
            var node = JsonNode.Parse(json)!;
            var authData = Base64Url.DecodeFromChars(node["response"]!["authenticatorData"]!.GetValue<string>());
            authData[32] |= 0x04; // claim user verification after the fact
            node["response"]!["authenticatorData"] = Base64Url.EncodeToString(authData);
            return node.ToJsonString();
        }));
    }

    [Fact]
    public void Rejects_a_credential_of_another_user()
    {
        var rp = new RelyingParty(Options());
        var key = new SoftwareAuthenticator(Origin);
        var (_, stored) = Register(rp, key);
        var (options, state) = rp.BeginAssertion(Encoding.UTF8.GetBytes("someone-else"), []);
        Assert.Throws<WebAuthnException>(() => rp.CompleteAssertion(CredentialResponse.Parse(key.Get(options)), state, stored));
    }

    [Fact]
    public void Detects_a_cloned_authenticator_by_its_signature_counter()
    {
        var rp = new RelyingParty(Options());
        var key = new SoftwareAuthenticator(Origin);
        var (_, stored) = Register(rp, key);
        var first = SignIn(rp, key, stored);

        key.IncrementCounter = false;
        var ex = Assert.Throws<WebAuthnException>(() => SignIn(rp, key, stored with { SignCount = first.SignCount }));
        Assert.Contains("cloned", ex.Message);
    }

    [Fact]
    public void Accepts_self_attestation_but_does_not_trust_it()
    {
        var rp = new RelyingParty(Options(o => o.Attestation = "direct"));
        var (registered, _) = Register(rp, new SoftwareAuthenticator(Origin) { Attestation = AttestationMode.Self });
        Assert.Equal(AttestationType.Self, registered.AttestationType);
        Assert.False(registered.AttestationTrusted);
    }

    [Fact]
    public void Trusted_packed_attestation_chains_to_the_vendor_root()
    {
        var ca = new TestAttestationCa();
        var rp = new RelyingParty(Options(o => { o.Attestation = "direct"; o.RequireTrusted = true; o.Anchors = [ca.Root]; }));
        var (registered, _) = Register(rp, new SoftwareAuthenticator(Origin) { Attestation = AttestationMode.Packed, Ca = ca });

        Assert.Equal("packed", registered.AttestationFormat);
        Assert.Equal(AttestationType.Basic, registered.AttestationType);
        Assert.True(registered.AttestationTrusted);
        Assert.Contains("O=Test Vendor", registered.AttestationCertificate!.Subject);
    }

    [Fact]
    public void Trusted_fido_u2f_attestation()
    {
        var ca = new TestAttestationCa();
        var rp = new RelyingParty(Options(o => { o.Attestation = "direct"; o.RequireTrusted = true; o.Anchors = [ca.Root]; }));
        var (registered, _) = Register(rp, new SoftwareAuthenticator(Origin) { Attestation = AttestationMode.FidoU2f, Ca = ca });
        Assert.Equal("fido-u2f", registered.AttestationFormat);
        Assert.True(registered.AttestationTrusted);
    }

    [Theory]
    [InlineData(AttestationMode.None)]
    [InlineData(AttestationMode.Self)]
    public void Required_trust_rejects_unattested_keys(AttestationMode mode)
    {
        var ca = new TestAttestationCa();
        var rp = new RelyingParty(Options(o => { o.Attestation = "direct"; o.RequireTrusted = true; o.Anchors = [ca.Root]; }));
        var ex = Assert.Throws<WebAuthnException>(() => Register(rp, new SoftwareAuthenticator(Origin) { Attestation = mode }));
        Assert.Contains("not trusted", ex.Message);
    }

    [Fact]
    public void Required_trust_rejects_a_certificate_from_another_vendor()
    {
        var yubico = new TestAttestationCa("Pretend Yubico Root");
        var other = new TestAttestationCa("Other Vendor Root");
        var rp = new RelyingParty(Options(o => { o.Attestation = "direct"; o.RequireTrusted = true; o.Anchors = [yubico.Root]; }));
        Assert.Throws<WebAuthnException>(() => Register(rp, new SoftwareAuthenticator(Origin) { Attestation = AttestationMode.Packed, Ca = other }));
    }

    [Fact]
    public void Aaguid_allowlist_limits_the_authenticator_models()
    {
        var ca = new TestAttestationCa();
        var allowed = Guid.Parse("cb69481e-8ff7-4039-93ec-0a2729a154a8");
        var rp = new RelyingParty(Options(o => { o.Attestation = "direct"; o.Anchors = [ca.Root]; o.Aaguids = [allowed]; }));

        Register(rp, new SoftwareAuthenticator(Origin) { Attestation = AttestationMode.Packed, Ca = ca, Aaguid = allowed });

        var ex = Assert.Throws<WebAuthnException>(() =>
            Register(rp, new SoftwareAuthenticator(Origin) { Attestation = AttestationMode.Packed, Ca = ca, Aaguid = Guid.NewGuid() }));
        Assert.Contains("not allowed", ex.Message);

        // Without trusted attestation the AAGUID is only a claim, so the allowlist rejects it.
        Assert.Throws<WebAuthnException>(() => Register(rp, new SoftwareAuthenticator(Origin) { Aaguid = allowed }));
    }

    [Fact]
    public void Rejects_certificate_whose_aaguid_differs_from_authenticator_data()
    {
        var ca = new TestAttestationCa();
        var rp = new RelyingParty(Options(o => { o.Attestation = "direct"; o.Anchors = [ca.Root]; }));
        // Certificate issued for one model, authenticator data claims another.
        var key = new SoftwareAuthenticator(Origin) { Attestation = AttestationMode.Packed, Ca = ca, CertificateAaguid = Guid.NewGuid() };
        var ex = Assert.Throws<WebAuthnException>(() => Register(rp, key));
        Assert.Contains("AAGUID", ex.Message);
    }

    // ------------------------------------------------------------------ elliptic-curve algorithms

    [Fact]
    public void Offers_the_configured_algorithms_in_order()
    {
        var rp = new RelyingParty(Options(o => o.Algorithms = CoseAlgorithm.EllipticCurve));
        var (json, _) = rp.BeginRegistration(new UserEntity(UserHandle, "alice", "Alice"), []);
        var algs = JsonNode.Parse(json)!["pubKeyCredParams"]!.AsArray().Select(p => p!["alg"]!.GetValue<int>());
        Assert.Equal([-7, -8, -35, -36], algs);
    }

    [Fact]
    public void Registers_and_signs_in_with_an_Ed25519_key()
    {
        var rp = new RelyingParty(Options());
        var key = new SoftwareAuthenticator(Origin) { Algorithm = CoseAlgorithm.EdDSA };

        var (registered, stored) = Register(rp, key);
        Assert.Equal(CoseAlgorithm.EdDSA, registered.Algorithm);
        Assert.True(CoseKey.Decode(registered.PublicKey).IsEllipticCurve);

        var passwordless = SignIn(rp, key, stored);
        var secondFactor = SignIn(rp, key, stored with { SignCount = passwordless.SignCount }, UserHandle);
        Assert.Equal(2u, secondFactor.SignCount);
    }

    [Fact]
    public void Ed25519_key_with_trusted_vendor_attestation_and_self_attestation()
    {
        // YubiKeys sign the packed attestation with their ECDSA attestation key, also for EdDSA credentials.
        var ca = new TestAttestationCa();
        var rp = new RelyingParty(Options(o => { o.Attestation = "direct"; o.RequireTrusted = true; o.Anchors = [ca.Root]; }));
        var (registered, _) = Register(rp, new SoftwareAuthenticator(Origin) { Algorithm = CoseAlgorithm.EdDSA, Attestation = AttestationMode.Packed, Ca = ca });
        Assert.True(registered.AttestationTrusted);

        // Self attestation is signed with the Ed25519 credential key itself.
        var open = new RelyingParty(Options(o => o.Attestation = "direct"));
        var (self, _) = Register(open, new SoftwareAuthenticator(Origin) { Algorithm = CoseAlgorithm.EdDSA, Attestation = AttestationMode.Self });
        Assert.Equal(AttestationType.Self, self.AttestationType);
    }

    [Fact]
    public void Rejects_a_tampered_Ed25519_signature()
    {
        var rp = new RelyingParty(Options());
        var key = new SoftwareAuthenticator(Origin) { Algorithm = CoseAlgorithm.EdDSA };
        var (_, stored) = Register(rp, key);

        var ex = Assert.Throws<WebAuthnException>(() => SignIn(rp, key, stored, tamper: json =>
        {
            var node = JsonNode.Parse(json)!;
            var sig = Base64Url.DecodeFromChars(node["response"]!["signature"]!.GetValue<string>());
            sig[0] ^= 0x01;
            node["response"]!["signature"] = Base64Url.EncodeToString(sig);
            return node.ToJsonString();
        }));
        Assert.Contains("signature is invalid", ex.Message);
    }

    [Fact]
    public void Rejects_a_registration_with_an_algorithm_that_was_not_offered()
    {
        // The client offers EdDSA (e.g. a manipulated page), but the server only allows ES256.
        var lenient = new RelyingParty(Options());
        var strict = new RelyingParty(Options(o => o.Algorithms = [CoseAlgorithm.ES256]));
        var (options, state) = lenient.BeginRegistration(new UserEntity(UserHandle, "alice", "Alice"), []);
        var response = new SoftwareAuthenticator(Origin) { Algorithm = CoseAlgorithm.EdDSA }.Create(options);

        var ex = Assert.Throws<WebAuthnException>(() => strict.CompleteRegistration(response, state));
        Assert.Contains("was not requested", ex.Message);
    }

    [Fact]
    public void Tightened_algorithm_policy_also_blocks_existing_credentials()
    {
        var before = new RelyingParty(Options());
        var key = new SoftwareAuthenticator(Origin);
        var (_, stored) = Register(before, key); // ES256

        var eddsaOnly = new RelyingParty(Options(o => o.Algorithms = [CoseAlgorithm.EdDSA]));
        var ex = Assert.Throws<WebAuthnException>(() => SignIn(eddsaOnly, key, stored));
        Assert.Contains("no longer allowed", ex.Message);
    }

    [Theory]
    [InlineData("ES256", -7)]
    [InlineData("eddsa", -8)]
    [InlineData("-257", -257)]
    public void Parses_algorithm_names(string name, int expected) => Assert.Equal(expected, CoseAlgorithm.Parse(name));

    [Fact]
    public void Rejects_unknown_algorithm_names() => Assert.Throws<ArgumentException>(() => CoseAlgorithm.Parse("Ed448"));
}
