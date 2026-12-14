using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Extensions.Options;
using WebAuthn;

namespace YubiKeyServer;

/// <summary>
/// Development-only tool (capture.html) that records one real registration and one real sign-in of a hardware
/// key and saves them as a test fixture. tests/WebAuthn.Tests replays the fixtures against the real Yubico roots,
/// so the verification code is checked against genuine YubiKey output, not only the software authenticator.
/// Nothing is added to the user store.
/// </summary>
public static class CaptureEndpoints
{
    public const string FixtureFolder = "tests/WebAuthn.Tests/Fixtures/YubiKey";
    public const string SolutionFile = "YubiKeyValidation.slnx";

    public static void MapCapture(this WebApplication app)
    {
        if (!app.Environment.IsDevelopment()) return;

        var group = app.MapGroup("/api/capture");
        group.MapPost("/register/options", BeginRegistration);
        group.MapPost("/register", CompleteRegistration);
        group.MapPost("/assert", CompleteAssertion);
    }

    public sealed record BeginRequest(string Algorithm, string UserVerification = "preferred");

    private static readonly ConcurrentDictionary<string, CaptureSession> Sessions = new();

    private sealed class CaptureSession
    {
        public required RelyingParty Rp { get; init; }
        public required string Origin { get; init; }
        public required byte[] UserHandle { get; init; }
        public required string RegistrationOptions { get; init; }
        public required RegistrationState RegistrationState { get; init; }
        public required DateTimeOffset StartedAt { get; init; }
        public string? RegistrationResponse { get; set; }
        public RegisteredCredential? Registered { get; set; }
        public string? AssertionOptions { get; set; }
        public AssertionState? AssertionState { get; set; }
    }

    private static IResult BeginRegistration(BeginRequest request, HttpContext ctx, IOptionsMonitor<ServerSettings> settings,
        CertificateFiles certs, TimeProvider time)
    {
        int alg;
        try { alg = CoseAlgorithm.Parse(request.Algorithm); }
        catch (ArgumentException e) { return Results.BadRequest(new { error = e.Message }); }
        if (request.UserVerification is not ("required" or "preferred" or "discouraged"))
            return Results.BadRequest(new { error = "userVerification must be required, preferred or discouraged." });

        // Drop abandoned sessions.
        foreach (var (key, old) in Sessions)
            if (old.StartedAt < time.GetUtcNow().AddMinutes(-15)) Sessions.TryRemove(key, out _);

        // Record whatever the key sends; whether it is trusted is shown, not enforced.
        var rp = ValidationEndpoints.CreateRelyingParty(ctx, settings.CurrentValue, certs, time,
            algorithms: [alg], requireTrust: false, userVerification: request.UserVerification);

        // A random user handle: the fixture contains no account data.
        var userHandle = RandomNumberGenerator.GetBytes(16);
        var (options, state) = rp.BeginRegistration(new UserEntity(userHandle, "yubikey-capture", "YubiKey capture"), []);

        var session = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(16));
        Sessions[session] = new CaptureSession
        {
            Rp = rp, Origin = rp.Options.Origins.First(), UserHandle = userHandle, RegistrationOptions = options,
            RegistrationState = state, StartedAt = time.GetUtcNow(),
        };
        return Results.Ok(new { session, options = JsonNode.Parse(options) });
    }

    public sealed record CredentialRequest(string Session, JsonElement Credential);

    private static IResult CompleteRegistration(CredentialRequest request)
    {
        if (!Sessions.TryGetValue(request.Session, out var session) || session.Registered is not null)
            return Results.BadRequest(new { error = "Unbekannte oder bereits beendete Aufzeichnung. Bitte neu starten." });

        var json = request.Credential.GetRawText();
        try
        {
            session.Registered = session.Rp.CompleteRegistration(json, session.RegistrationState);
        }
        catch (WebAuthnException e)
        {
            Sessions.TryRemove(request.Session, out _);
            return Results.BadRequest(new { error = $"Registrierung abgelehnt: {e.Message}" });
        }
        session.RegistrationResponse = json;

        var (options, state) = session.Rp.BeginAssertion(session.UserHandle, [session.Registered.CredentialId]);
        session.AssertionOptions = options;
        session.AssertionState = state;
        return Results.Ok(new { registration = ValidationEndpoints.Describe(session.Registered), options = JsonNode.Parse(options) });
    }

    private static IResult CompleteAssertion(CredentialRequest request, IWebHostEnvironment env, IConfiguration config, TimeProvider time)
    {
        if (!Sessions.TryRemove(request.Session, out var session) || session.Registered is not { } registered || session.AssertionState is null)
            return Results.BadRequest(new { error = "Unbekannte Aufzeichnung oder Registrierung fehlt. Bitte neu starten." });

        var json = request.Credential.GetRawText();
        AssertionResult result;
        try
        {
            var stored = new StoredCredential(registered.CredentialId, registered.PublicKey, session.UserHandle, registered.SignCount, registered.IsBackupEligible);
            result = session.Rp.CompleteAssertion(CredentialResponse.Parse(json), session.AssertionState, stored);
        }
        catch (WebAuthnException e)
        {
            return Results.BadRequest(new { error = $"Anmeldung abgelehnt: {e.Message}" });
        }

        var fixture = new JsonObject
        {
            ["description"] = "Real hardware key output recorded with capture.html. Replayed by YubiKeyFixtureTests.",
            ["capturedAt"] = session.StartedAt.ToString("O"),
            ["rpId"] = session.Rp.Options.RpId,
            ["origin"] = session.Origin,
            ["userHandle"] = Convert.ToBase64String(session.UserHandle),
            ["algorithms"] = new JsonArray(session.Rp.Options.Algorithms.Select(a => (JsonNode)a).ToArray()),
            ["userVerification"] = session.Rp.Options.UserVerification,
            ["registration"] = new JsonObject
            {
                ["options"] = JsonNode.Parse(session.RegistrationOptions),
                ["response"] = JsonNode.Parse(session.RegistrationResponse!),
            },
            ["assertion"] = new JsonObject
            {
                ["options"] = JsonNode.Parse(session.AssertionOptions!),
                ["response"] = JsonNode.Parse(json),
            },
            // What the server saw at capture time; the replay test checks it gets the same result.
            ["expected"] = ValidationEndpoints.Describe(registered, result),
        };

        var folder = config["Capture:FixtureDir"] ?? FindFixtureFolder(env.ContentRootPath);
        Directory.CreateDirectory(folder);
        var name = $"{registered.Aaguid:D}-{CoseAlgorithm.Name(registered.Algorithm)}-{time.GetUtcNow():yyyyMMdd-HHmmss}.json".ToLowerInvariant();
        var path = Path.Combine(folder, name);
        File.WriteAllText(path, fixture.ToJsonString(new JsonSerializerOptions { WriteIndented = true }));

        return Results.Ok(new { saved = Path.GetFullPath(path), result = fixture["expected"]!.DeepClone() });
    }

    /// <summary>The fixture folder in the repository (found via the solution file), else App_Data/yubikey-captures.</summary>
    private static string FindFixtureFolder(string contentRoot)
    {
        for (var dir = new DirectoryInfo(contentRoot); dir is not null; dir = dir.Parent)
            if (File.Exists(Path.Combine(dir.FullName, SolutionFile)))
                return Path.Combine(dir.FullName, FixtureFolder);
        return Path.Combine(contentRoot, "App_Data", "yubikey-captures");
    }
}
