using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Extensions.Options;
using WebAuthn;

namespace YubiKeyServer;

/// <summary>
/// Registration and sign-in with a security key. Every response from the browser is verified by
/// <see cref="RelyingParty"/> against the configured policy (algorithms, attestation trust, models).
/// </summary>
public static class ValidationEndpoints
{
    public sealed record UserRequest(string? UserName);
    public sealed record CredentialRequest(string? Session, JsonElement Credential);

    private sealed record RegistrationCeremony(string UserName, RegistrationState State);
    private sealed record AssertionCeremony(string UserName, AssertionState State);

    public static void MapValidation(this WebApplication app)
    {
        var api = app.MapGroup("/api");
        api.MapGet("/policy", Policy);
        api.MapPost("/register/options", BeginRegistration);
        api.MapPost("/register", CompleteRegistration);
        api.MapPost("/login/options", BeginLogin);
        api.MapPost("/login", CompleteLogin);
    }

    /// <summary>The relying party for this request: the configured RP ID and origins, else the request's own host.</summary>
    public static RelyingParty CreateRelyingParty(HttpContext ctx, ServerSettings s, CertificateFiles certs, TimeProvider time,
        IReadOnlyList<int>? algorithms = null, bool? requireTrust = null, string? userVerification = null)
    {
        var origin = $"{ctx.Request.Scheme}://{ctx.Request.Host}";
        return new RelyingParty(new WebAuthnOptions
        {
            RpId = s.RpId.Length > 0 ? s.RpId : ctx.Request.Host.Host,
            RpName = s.RpName,
            Origins = s.Origins.Count > 0 ? s.Origins : [origin],
            Algorithms = algorithms ?? s.ParsedAlgorithms(),
            UserVerification = userVerification ?? s.UserVerification,
            Attestation = s.Attestation,
            AuthenticatorAttachment = s.AuthenticatorAttachment,
            // Non-discoverable credentials: the key's resident-credential slots stay free.
            ResidentKey = "discouraged",
            RequireTrustedAttestation = requireTrust ?? s.RequireTrustedAttestation,
            TrustAnchors = certs.Load(s.TrustAnchorFiles),
            Intermediates = certs.Load(s.IntermediateFiles),
            AllowedAaguids = s.AllowedAaguids.ToHashSet(),
        }, time);
    }

    private static IResult Policy(IOptionsMonitor<ServerSettings> settings, CertificateFiles certs)
    {
        var s = settings.CurrentValue;
        return Results.Ok(new
        {
            algorithms = s.ParsedAlgorithms().Select(CoseAlgorithm.Name),
            s.UserVerification,
            s.RequireTrustedAttestation,
            trustAnchors = certs.Load(s.TrustAnchorFiles).Select(c => c.Subject),
            allowedAaguids = s.AllowedAaguids,
        });
    }

    private static IResult BeginRegistration(UserRequest request, HttpContext ctx, IOptionsMonitor<ServerSettings> settings,
        CertificateFiles certs, TimeProvider time, UserStore users, CeremonyStore ceremonies)
    {
        if (ValidUserName(request.UserName) is not { } name)
            return Error("Bitte einen Benutzernamen eingeben (1–64 Zeichen).");

        var rp = CreateRelyingParty(ctx, settings.CurrentValue, certs, time);
        var user = users.GetOrCreate(name);
        byte[][] existing;
        lock (user) existing = user.Credentials.Select(c => c.Registered.CredentialId).ToArray();

        var (options, state) = rp.BeginRegistration(new UserEntity(user.Handle, user.Name, user.Name), existing);
        var session = ceremonies.Put(new RegistrationCeremony(user.Name, state), rp.Options.Timeout);
        return Results.Ok(new { session, options = JsonNode.Parse(options) });
    }

    private static IResult CompleteRegistration(CredentialRequest request, HttpContext ctx, IOptionsMonitor<ServerSettings> settings,
        CertificateFiles certs, TimeProvider time, UserStore users, CeremonyStore ceremonies, ILogger<RelyingParty> log)
    {
        if (ceremonies.Take<RegistrationCeremony>(request.Session) is not { } ceremony)
            return Error("Registrierung abgelaufen oder bereits verwendet. Bitte neu starten.");

        RegisteredCredential registered;
        try
        {
            registered = CreateRelyingParty(ctx, settings.CurrentValue, certs, time)
                .CompleteRegistration(request.Credential.GetRawText(), ceremony.State);
        }
        catch (WebAuthnException e)
        {
            log.LogWarning("Registration for {User} rejected: {Reason}", ceremony.UserName, e.Message);
            return Error($"Registrierung abgelehnt: {e.Message}");
        }

        if (users.FindCredential(registered.CredentialId) is not null)
            return Error("Dieser Schlüssel ist bereits registriert.");

        var user = users.GetOrCreate(ceremony.UserName);
        lock (user) user.Credentials.Add(new SavedCredential { Registered = registered, SignCount = registered.SignCount });
        log.LogInformation("Registered {Alg} key for {User}: AAGUID {Aaguid}, attestation {Format}, trusted {Trusted}",
            CoseAlgorithm.Name(registered.Algorithm), user.Name, registered.Aaguid, registered.AttestationFormat, registered.AttestationTrusted);
        return Results.Ok(new { userName = user.Name, credential = Describe(registered) });
    }

    private static IResult BeginLogin(UserRequest request, HttpContext ctx, IOptionsMonitor<ServerSettings> settings,
        CertificateFiles certs, TimeProvider time, UserStore users, CeremonyStore ceremonies)
    {
        byte[][] ids = [];
        var user = ValidUserName(request.UserName) is { } name ? users.Find(name) : null;
        if (user is not null)
            lock (user) ids = user.Credentials.Select(c => c.Registered.CredentialId).ToArray();
        if (user is null || ids.Length == 0)
            return Error("Für diesen Benutzernamen ist kein Schlüssel registriert.");

        var rp = CreateRelyingParty(ctx, settings.CurrentValue, certs, time);
        var (options, state) = rp.BeginAssertion(user.Handle, ids);
        var session = ceremonies.Put(new AssertionCeremony(user.Name, state), rp.Options.Timeout);
        return Results.Ok(new { session, options = JsonNode.Parse(options) });
    }

    private static IResult CompleteLogin(CredentialRequest request, HttpContext ctx, IOptionsMonitor<ServerSettings> settings,
        CertificateFiles certs, TimeProvider time, UserStore users, CeremonyStore ceremonies, ILogger<RelyingParty> log)
    {
        if (ceremonies.Take<AssertionCeremony>(request.Session) is not { } ceremony)
            return Error("Anmeldung abgelaufen oder bereits verwendet. Bitte neu starten.");

        try
        {
            var response = CredentialResponse.Parse(request.Credential.GetRawText());
            var found = users.FindCredential(response.Id);
            if (found is null || found.Value.User.Name != ceremony.UserName)
                throw new WebAuthnException("Unknown credential.");
            var (user, saved) = found.Value;

            AssertionResult result;
            lock (user)
            {
                var stored = new StoredCredential(saved.Registered.CredentialId, saved.Registered.PublicKey, user.Handle,
                    saved.SignCount, saved.Registered.IsBackupEligible);
                result = CreateRelyingParty(ctx, settings.CurrentValue, certs, time).CompleteAssertion(response, ceremony.State, stored);
                saved.SignCount = result.SignCount;
                saved.LastUsed = time.GetUtcNow();
            }
            log.LogInformation("{User} signed in, counter {Count}", user.Name, result.SignCount);
            return Results.Ok(new
            {
                userName = user.Name,
                algorithm = CoseAlgorithm.Name(saved.Registered.Algorithm),
                signCount = result.SignCount,
                userVerified = result.IsUserVerified,
                attestationTrusted = saved.Registered.AttestationTrusted,
            });
        }
        catch (WebAuthnException e)
        {
            log.LogWarning("Sign-in for {User} rejected: {Reason}", ceremony.UserName, e.Message);
            return Error($"Anmeldung abgelehnt: {e.Message}");
        }
    }

    public static JsonObject Describe(RegisteredCredential c, AssertionResult? a = null)
    {
        var o = new JsonObject
        {
            ["algorithm"] = CoseAlgorithm.Name(c.Algorithm),
            ["aaguid"] = c.Aaguid.ToString(),
            ["attestationFormat"] = c.AttestationFormat,
            ["attestationType"] = c.AttestationType.ToString(),
            ["attestationTrusted"] = c.AttestationTrusted,
            ["attestationCertificateSubject"] = c.AttestationCertificate?.Subject,
            ["attestationCertificateIssuer"] = c.AttestationCertificate?.Issuer,
            ["transports"] = new JsonArray(c.Transports.Select(t => (JsonNode)t).ToArray()),
            ["registrationSignCount"] = c.SignCount,
            ["registrationUserVerified"] = c.IsUserVerified,
            ["backupEligible"] = c.IsBackupEligible,
        };
        if (a is not null)
        {
            o["assertionSignCount"] = a.SignCount;
            o["assertionUserVerified"] = a.IsUserVerified;
        }
        return o;
    }

    private static string? ValidUserName(string? name) =>
        name?.Trim() is { Length: > 0 and <= 64 } n ? n : null;

    private static IResult Error(string message) => Results.BadRequest(new { error = message });
}
