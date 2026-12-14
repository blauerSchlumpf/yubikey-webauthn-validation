using System.Net;
using System.Net.Http.Json;
using System.Text.Json.Nodes;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.Configuration;
using WebAuthn;
using WebAuthn.Tests;

namespace YubiKeyServer.Tests;

/// <summary>The server with a throwaway "vendor" CA as its only trust anchor, in place of the Yubico roots.</summary>
public sealed class ServerFactory : WebApplicationFactory<Program>
{
    public const string Origin = "http://localhost"; // the test server's origin
    public TestAttestationCa Vendor { get; } = new("Test Yubico-like Root");
    public string FixtureDir { get; } = Path.Combine(Path.GetTempPath(), "yubikey-capture-" + Guid.NewGuid().ToString("N"));
    private readonly string _rootFile = Path.Combine(Path.GetTempPath(), $"test-root-{Guid.NewGuid():N}.pem");

    public ServerFactory() => File.WriteAllText(_rootFile, Vendor.RootPem());

    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        builder.UseEnvironment("Development");
        builder.ConfigureAppConfiguration(c => c.AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["WebAuthn:TrustAnchorFiles:0"] = _rootFile,
            ["WebAuthn:IntermediateFiles:0"] = _rootFile,
            ["Capture:FixtureDir"] = FixtureDir, // never write into the repository from tests
        }));
    }

    protected override void Dispose(bool disposing)
    {
        base.Dispose(disposing);
        File.Delete(_rootFile);
        if (Directory.Exists(FixtureDir)) Directory.Delete(FixtureDir, recursive: true);
    }
}

public class ServerTests(ServerFactory factory) : IClassFixture<ServerFactory>
{
    private static async Task<JsonNode> PostAsync(HttpClient client, string url, object body, HttpStatusCode expected = HttpStatusCode.OK)
    {
        var res = await client.PostAsJsonAsync(url, body);
        var json = JsonNode.Parse(await res.Content.ReadAsStringAsync())!;
        Assert.True(res.StatusCode == expected, $"{url}: {res.StatusCode} {json}");
        return json;
    }

    private SoftwareAuthenticator TrustedKey(int alg = CoseAlgorithm.ES256) =>
        new(ServerFactory.Origin) { Algorithm = alg, Attestation = AttestationMode.Packed, Ca = factory.Vendor };

    private static async Task<JsonNode> Register(HttpClient client, SoftwareAuthenticator key, string user, HttpStatusCode expected = HttpStatusCode.OK)
    {
        var begin = await PostAsync(client, "/api/register/options", new { userName = user });
        return await PostAsync(client, "/api/register",
            new { session = begin["session"]!.GetValue<string>(), credential = JsonNode.Parse(key.Create(begin["options"]!.ToJsonString())) }, expected);
    }

    private static async Task<JsonNode> Login(HttpClient client, SoftwareAuthenticator key, string user, HttpStatusCode expected = HttpStatusCode.OK)
    {
        var begin = await PostAsync(client, "/api/login/options", new { userName = user });
        return await PostAsync(client, "/api/login",
            new { session = begin["session"]!.GetValue<string>(), credential = JsonNode.Parse(key.Get(begin["options"]!.ToJsonString())) }, expected);
    }

    [Theory]
    [InlineData(CoseAlgorithm.ES256, "ES256")]
    [InlineData(CoseAlgorithm.EdDSA, "EdDSA")]
    public async Task Attested_key_registers_and_signs_in(int alg, string name)
    {
        var client = factory.CreateClient();
        var key = TrustedKey(alg);
        var user = "user-" + name;

        var reg = await Register(client, key, user);
        Assert.Equal(name, reg["credential"]!["algorithm"]!.GetValue<string>());
        Assert.True(reg["credential"]!["attestationTrusted"]!.GetValue<bool>());

        var first = await Login(client, key, user);
        var second = await Login(client, key, user);
        Assert.Equal(user, first["userName"]!.GetValue<string>());
        Assert.True(second["signCount"]!.GetValue<uint>() > first["signCount"]!.GetValue<uint>());
    }

    [Fact]
    public async Task Offers_only_elliptic_curve_algorithms()
    {
        var begin = await PostAsync(factory.CreateClient(), "/api/register/options", new { userName = "policy" });
        var algs = begin["options"]!["pubKeyCredParams"]!.AsArray().Select(p => p!["alg"]!.GetValue<int>());
        Assert.Equal([CoseAlgorithm.ES256, CoseAlgorithm.EdDSA], algs);
    }

    [Theory]
    [InlineData(AttestationMode.None)]
    [InlineData(AttestationMode.Self)]
    public async Task Keys_without_trusted_attestation_are_rejected(AttestationMode mode)
    {
        var key = new SoftwareAuthenticator(ServerFactory.Origin) { Attestation = mode };
        var res = await Register(factory.CreateClient(), key, "untrusted-" + mode, HttpStatusCode.BadRequest);
        Assert.Contains("abgelehnt", res["error"]!.GetValue<string>());
    }

    [Fact]
    public async Task Keys_from_another_vendor_are_rejected()
    {
        var key = new SoftwareAuthenticator(ServerFactory.Origin) { Attestation = AttestationMode.Packed, Ca = new TestAttestationCa("Other vendor") };
        var res = await Register(factory.CreateClient(), key, "other-vendor", HttpStatusCode.BadRequest);
        Assert.Contains("not trusted", res["error"]!.GetValue<string>());
    }

    [Fact]
    public async Task Responses_for_another_origin_are_rejected()
    {
        var client = factory.CreateClient();
        var key = TrustedKey();
        await Register(client, key, "phished");

        key.Origin = "https://login.examp1e.com";
        var res = await Login(client, key, "phished", HttpStatusCode.BadRequest);
        Assert.Contains("Origin", res["error"]!.GetValue<string>());
    }

    [Fact]
    public async Task A_sign_in_response_can_be_used_only_once()
    {
        var client = factory.CreateClient();
        var key = TrustedKey();
        await Register(client, key, "replay");

        var begin = await PostAsync(client, "/api/login/options", new { userName = "replay" });
        var body = new { session = begin["session"]!.GetValue<string>(), credential = JsonNode.Parse(key.Get(begin["options"]!.ToJsonString())) };
        await PostAsync(client, "/api/login", body);
        await PostAsync(client, "/api/login", body, HttpStatusCode.BadRequest);
    }

    [Fact]
    public async Task Another_users_key_cannot_sign_in()
    {
        var client = factory.CreateClient();
        var alice = TrustedKey();
        var mallory = TrustedKey();
        await Register(client, alice, "alice");
        await Register(client, mallory, "mallory");

        // Mallory answers Alice's challenge with her own (registered) key.
        var begin = await PostAsync(client, "/api/login/options", new { userName = "alice" });
        var options = JsonNode.Parse(begin["options"]!.ToJsonString())!;
        options["allowCredentials"] = new JsonArray();
        await PostAsync(client, "/api/login",
            new { session = begin["session"]!.GetValue<string>(), credential = JsonNode.Parse(mallory.Get(options.ToJsonString())) },
            HttpStatusCode.BadRequest);
    }

    [Fact]
    public async Task Unknown_users_get_no_sign_in_options()
    {
        await PostAsync(factory.CreateClient(), "/api/login/options", new { userName = "nobody" }, HttpStatusCode.BadRequest);
    }
}
