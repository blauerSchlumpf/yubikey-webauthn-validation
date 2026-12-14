using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace WebAuthn;

/// <summary>
/// Server side of the two WebAuthn ceremonies. Each one has two steps:
/// <list type="number">
/// <item><c>Begin*</c> returns the options JSON for the browser (<c>PublicKeyCredential.parse*OptionsFromJSON</c>)
///   and a state object that the caller keeps server-side.</item>
/// <item><c>Complete*</c> verifies the browser's <c>credential.toJSON()</c> against that state.</item>
/// </list>
/// Step numbers in comments refer to WebAuthn Level 3, §7.1 (registration) and §7.2 (authentication).
/// Every failure throws <see cref="WebAuthnException"/>.
/// </summary>
public sealed class RelyingParty(WebAuthnOptions options, TimeProvider? time = null)
{
    private readonly TimeProvider _time = time ?? TimeProvider.System;

    public WebAuthnOptions Options => options;

    // ------------------------------------------------------------------ registration

    public (string OptionsJson, RegistrationState State) BeginRegistration(UserEntity user, IEnumerable<byte[]> excludeCredentialIds)
    {
        if (user.Id.Length is 0 or > 64) throw new ArgumentException("The user handle must be 1 to 64 bytes.", nameof(user));
        var challenge = RandomNumberGenerator.GetBytes(options.ChallengeSize);

        var json = WriteJson(w =>
        {
            w.WriteStartObject("rp");
            w.WriteString("id", options.RpId);
            w.WriteString("name", string.IsNullOrEmpty(options.RpName) ? options.RpId : options.RpName);
            w.WriteEndObject();

            w.WriteStartObject("user");
            w.WriteString("id", B64.Encode(user.Id));
            w.WriteString("name", user.Name);
            w.WriteString("displayName", user.DisplayName);
            w.WriteEndObject();

            w.WriteString("challenge", B64.Encode(challenge));

            w.WriteStartArray("pubKeyCredParams");
            foreach (var alg in options.Algorithms)
            {
                w.WriteStartObject();
                w.WriteString("type", "public-key");
                w.WriteNumber("alg", alg);
                w.WriteEndObject();
            }
            w.WriteEndArray();

            w.WriteNumber("timeout", (long)options.Timeout.TotalMilliseconds);
            WriteDescriptors(w, "excludeCredentials", excludeCredentialIds);

            w.WriteStartObject("authenticatorSelection");
            if (options.AuthenticatorAttachment is { } attachment) w.WriteString("authenticatorAttachment", attachment);
            w.WriteString("residentKey", options.ResidentKey);
            w.WriteBoolean("requireResidentKey", options.ResidentKey == "required");
            w.WriteString("userVerification", options.UserVerification);
            w.WriteEndObject();

            w.WriteString("attestation", options.Attestation);
        });

        return (json, new RegistrationState(challenge, user.Id, _time.GetUtcNow() + options.Timeout));
    }

    public RegisteredCredential CompleteRegistration(string credentialJson, RegistrationState state)
    {
        CheckNotExpired(state.ExpiresAt);

        // 1-6. Parse the response and the client data.
        var response = CredentialResponse.Parse(credentialJson);
        if (response.AttestationObject is null) throw new WebAuthnException("This is not a registration response.");

        // 7-11. type, challenge, origin.
        var clientData = ClientData.Parse(response.ClientDataJson);
        VerifyClientData(clientData, "webauthn.create", state.Challenge);

        // 12. hash of clientDataJSON
        var clientDataHash = SHA256.HashData(response.ClientDataJson);

        // 13. CBOR-decode the attestation object.
        var attestation = AttestationObject.Parse(response.AttestationObject);
        var authData = AuthenticatorData.Parse(attestation.AuthData);

        // 14-18. rpIdHash, UP, UV, BE/BS.
        VerifyAuthenticatorData(authData);

        // 19. The credential public key algorithm must be one we asked for.
        if (authData.CredentialId is null || authData.CredentialPublicKey is null || authData.Aaguid is null)
            throw new WebAuthnException("The authenticator data contains no attested credential.");
        if (!options.Algorithms.Contains(authData.CredentialPublicKey.Algorithm))
            throw new WebAuthnException($"Algorithm {authData.CredentialPublicKey.Algorithm} was not requested.");
        if (!authData.CredentialId.AsSpan().SequenceEqual(response.Id))
            throw new WebAuthnException("The credential ID in the authenticator data does not match the response.");

        // 20-21. Verify the attestation statement for its format.
        var verification = AttestationVerifier.Verify(attestation, authData, clientDataHash, options, _time.GetUtcNow());

        // 22-23. Trust policy.
        if (options.RequireTrustedAttestation && !verification.Trusted)
            throw new WebAuthnException($"The authenticator's attestation ({attestation.Format}, {verification.Type}) is not trusted.");
        if (options.AllowedAaguids.Count > 0)
        {
            if (!verification.Trusted)
                throw new WebAuthnException("An authenticator model allowlist is set, but the attestation is not trusted.");
            if (!options.AllowedAaguids.Contains(authData.Aaguid.Value))
                throw new WebAuthnException($"Authenticator model {authData.Aaguid} is not allowed.");
        }

        // 24-26 (credential ID not yet registered) is the caller's job: it owns the storage.
        return new RegisteredCredential
        {
            CredentialId = authData.CredentialId,
            PublicKey = authData.CredentialPublicKey.Raw,
            Algorithm = authData.CredentialPublicKey.Algorithm,
            SignCount = authData.SignCount,
            Aaguid = authData.Aaguid.Value,
            Transports = response.Transports,
            IsUserVerified = authData.UserVerified,
            IsBackupEligible = authData.BackupEligible,
            IsBackedUp = authData.BackedUp,
            AttestationFormat = attestation.Format,
            AttestationType = verification.Type,
            AttestationTrusted = verification.Trusted,
            AttestationCertificate = verification.Certificate,
            AttestationObject = response.AttestationObject,
            ClientDataJson = response.ClientDataJson,
        };
    }

    // ------------------------------------------------------------------ authentication

    /// <param name="userHandle">The known user (second factor), or null for passwordless with a discoverable credential.</param>
    /// <param name="allowCredentialIds">The user's credentials; empty for passwordless.</param>
    public (string OptionsJson, AssertionState State) BeginAssertion(byte[]? userHandle, IEnumerable<byte[]> allowCredentialIds)
    {
        var challenge = RandomNumberGenerator.GetBytes(options.ChallengeSize);
        var allowed = allowCredentialIds.ToArray();

        var json = WriteJson(w =>
        {
            w.WriteString("challenge", B64.Encode(challenge));
            w.WriteNumber("timeout", (long)options.Timeout.TotalMilliseconds);
            w.WriteString("rpId", options.RpId);
            WriteDescriptors(w, "allowCredentials", allowed);
            w.WriteString("userVerification", options.UserVerification);
        });

        return (json, new AssertionState(challenge, userHandle, allowed, _time.GetUtcNow() + options.Timeout));
    }

    /// <summary>
    /// Verifies an assertion. Look up <paramref name="credential"/> by <see cref="CredentialResponse.Id"/> first
    /// (use <see cref="CredentialResponse.Parse"/>), then call this.
    /// </summary>
    public AssertionResult CompleteAssertion(CredentialResponse response, AssertionState state, StoredCredential credential)
    {
        CheckNotExpired(state.ExpiresAt);
        if (response.AuthenticatorData is null || response.Signature is null)
            throw new WebAuthnException("This is not an authentication response.");

        // 5. If allowCredentials was given, the credential must be one of them.
        if (state.AllowedCredentialIds.Length > 0 && !state.AllowedCredentialIds.Any(id => id.AsSpan().SequenceEqual(response.Id)))
            throw new WebAuthnException("The credential was not in allowCredentials.");
        if (!credential.CredentialId.AsSpan().SequenceEqual(response.Id))
            throw new WebAuthnException("The stored credential does not match the response.");

        // 6. Identify the user and check that they own the credential.
        if (state.UserHandle is not null)
        {
            if (!CryptographicOperations.FixedTimeEquals(state.UserHandle, credential.UserHandle))
                throw new WebAuthnException("The credential belongs to a different user.");
            if (response.UserHandle is not null && !CryptographicOperations.FixedTimeEquals(response.UserHandle, credential.UserHandle))
                throw new WebAuthnException("The user handle does not match.");
        }
        else
        {
            if (response.UserHandle is null) throw new WebAuthnException("A user handle is required for passwordless sign-in.");
            if (!CryptographicOperations.FixedTimeEquals(response.UserHandle, credential.UserHandle))
                throw new WebAuthnException("The user handle does not match the credential.");
        }

        // 10-14. client data
        var clientData = ClientData.Parse(response.ClientDataJson);
        VerifyClientData(clientData, "webauthn.get", state.Challenge);

        // 15-18. authenticator data
        var authData = AuthenticatorData.Parse(response.AuthenticatorData);
        VerifyAuthenticatorData(authData);

        // 19. Backup eligibility is fixed when the credential is created.
        if (authData.BackupEligible != credential.IsBackupEligible)
            throw new WebAuthnException("The backup eligibility of the credential changed.");

        // 20-21. Signature over authData || SHA-256(clientDataJSON) with the stored public key.
        var key = CoseKey.Decode(credential.PublicKey);
        // Not in the spec: the algorithm policy also applies to credentials registered before it was tightened,
        // e.g. RSA keys stop working once only elliptic-curve algorithms are allowed.
        if (!options.Algorithms.Contains(key.Algorithm))
            throw new WebAuthnException($"Algorithm {key.Algorithm} of this credential is no longer allowed.");
        byte[] signed = [.. response.AuthenticatorData, .. SHA256.HashData(response.ClientDataJson)];
        if (!key.Verify(signed, response.Signature))
            throw new WebAuthnException("The signature is invalid.");

        // 22. Signature counter: a counter that does not increase points to a cloned authenticator.
        if ((authData.SignCount != 0 || credential.SignCount != 0) && authData.SignCount <= credential.SignCount
            && options.RejectSignCountRegression)
            throw new WebAuthnException("The signature counter did not increase; the authenticator may be cloned.");

        return new AssertionResult(response.Id, credential.UserHandle, authData.SignCount, authData.UserVerified, authData.BackedUp);
    }

    // ------------------------------------------------------------------ shared checks

    private void CheckNotExpired(DateTimeOffset expiresAt)
    {
        if (_time.GetUtcNow() > expiresAt) throw new WebAuthnException("The challenge has expired.");
    }

    private void VerifyClientData(ClientData clientData, string expectedType, byte[] expectedChallenge)
    {
        if (clientData.Type != expectedType)
            throw new WebAuthnException($"clientData.type is \"{clientData.Type}\", expected \"{expectedType}\".");
        if (!CryptographicOperations.FixedTimeEquals(clientData.Challenge, expectedChallenge))
            throw new WebAuthnException("The challenge does not match.");
        if (!options.Origins.Contains(clientData.Origin, StringComparer.Ordinal))
            throw new WebAuthnException($"Origin \"{clientData.Origin}\" is not allowed.");
        // We never embed the ceremony in a cross-origin iframe.
        if (clientData.CrossOrigin || clientData.TopOrigin is not null)
            throw new WebAuthnException("Cross-origin ceremonies are not allowed.");
    }

    private void VerifyAuthenticatorData(AuthenticatorData authData)
    {
        var expectedRpIdHash = SHA256.HashData(Encoding.UTF8.GetBytes(options.RpId));
        if (!CryptographicOperations.FixedTimeEquals(authData.RpIdHash, expectedRpIdHash))
            throw new WebAuthnException("The rpIdHash does not match the RP ID.");
        if (!authData.UserPresent)
            throw new WebAuthnException("User presence was not confirmed (the key was not touched).");
        if (options.UserVerification == "required" && !authData.UserVerified)
            throw new WebAuthnException("User verification (PIN / biometric) is required.");
        if (!authData.BackupEligible && authData.BackedUp)
            throw new WebAuthnException("Invalid flags: backed up but not backup eligible.");
    }

    private static void WriteDescriptors(Utf8JsonWriter w, string name, IEnumerable<byte[]> ids)
    {
        w.WriteStartArray(name);
        foreach (var id in ids)
        {
            w.WriteStartObject();
            w.WriteString("type", "public-key");
            w.WriteString("id", B64.Encode(id));
            w.WriteEndObject();
        }
        w.WriteEndArray();
    }

    private static string WriteJson(Action<Utf8JsonWriter> body)
    {
        using var stream = new MemoryStream();
        using (var w = new Utf8JsonWriter(stream))
        {
            w.WriteStartObject();
            body(w);
            w.WriteEndObject();
        }
        return Encoding.UTF8.GetString(stream.ToArray());
    }
}
