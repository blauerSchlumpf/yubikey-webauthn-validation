using System.Net;
using System.Net.Http.Json;
using System.Text.Json.Nodes;
using WebAuthn;
using WebAuthn.Tests;

namespace YubiKeyServer.Tests;

/// <summary>The capture tool, driven with the software authenticator instead of a real key.</summary>
public class CaptureTests(ServerFactory factory) : IClassFixture<ServerFactory>
{
    private static async Task<JsonNode> PostAsync(HttpClient client, string url, object body, HttpStatusCode expected = HttpStatusCode.OK)
    {
        var res = await client.PostAsJsonAsync(url, body);
        var json = JsonNode.Parse(await res.Content.ReadAsStringAsync())!;
        Assert.True(res.StatusCode == expected, $"{url}: {res.StatusCode} {json}");
        return json;
    }

    [Theory]
    [InlineData("ES256", CoseAlgorithm.ES256)]
    [InlineData("EdDSA", CoseAlgorithm.EdDSA)]
    public async Task Records_a_fixture_that_replays(string name, int alg)
    {
        var client = factory.CreateClient();
        var key = new SoftwareAuthenticator(ServerFactory.Origin) { Algorithm = alg, Attestation = AttestationMode.Packed, Ca = factory.Vendor };

        var begin = await PostAsync(client, "/api/capture/register/options", new { algorithm = name });
        Assert.Equal([alg], begin["options"]!["pubKeyCredParams"]!.AsArray().Select(p => p!["alg"]!.GetValue<int>()));
        Assert.Equal("discouraged", begin["options"]!["authenticatorSelection"]!["residentKey"]!.GetValue<string>());
        var session = begin["session"]!.GetValue<string>();

        var reg = await PostAsync(client, "/api/capture/register",
            new { session, credential = JsonNode.Parse(key.Create(begin["options"]!.ToJsonString())) });
        Assert.True(reg["registration"]!["attestationTrusted"]!.GetValue<bool>());

        var done = await PostAsync(client, "/api/capture/assert",
            new { session, credential = JsonNode.Parse(key.Get(reg["options"]!.ToJsonString())) });
        var path = done["saved"]!.GetValue<string>();
        Assert.StartsWith(factory.FixtureDir, path);

        // The saved file replays through the library, as YubiKeyFixtureTests does with real recordings.
        var recorded = RecordedCeremony.Load(path, [factory.Vendor.Root]);
        var (registered, signedIn) = recorded.Replay();
        Assert.Equal(alg, registered.Algorithm);
        Assert.True(registered.AttestationTrusted);
        Assert.Equal(recorded.Expected["assertionSignCount"]!.GetValue<uint>(), signedIn.SignCount);
    }

    [Fact]
    public async Task Rejects_unknown_algorithms_and_sessions()
    {
        var client = factory.CreateClient();
        await PostAsync(client, "/api/capture/register/options", new { algorithm = "Ed448" }, HttpStatusCode.BadRequest);
        await PostAsync(client, "/api/capture/register", new { session = "nope", credential = new { } }, HttpStatusCode.BadRequest);
    }
}
