using System.Buffers.Binary;
using System.Buffers.Text;
using System.Formats.Asn1;
using System.Formats.Cbor;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace WebAuthn.Tests;

public enum AttestationMode { None, Self, Packed, FidoU2f }

/// <summary>
/// A software FIDO2 authenticator plus the browser part of WebAuthn: takes the server's options JSON and returns
/// what <c>credential.toJSON()</c> would. Shared by the library tests and the server tests.
/// It works against any server implementation, so it also checks that the custom engine and ASP.NET Identity agree.
/// </summary>
public sealed class SoftwareAuthenticator(string origin)
{
    private sealed record Credential(byte[] Id, CredentialKey Key, byte[] UserHandle, string RpId)
    {
        public uint SignCount { get; set; }
    }

    private readonly List<Credential> _credentials = [];

    public string Origin { get; set; } = origin;
    /// <summary>The COSE algorithm of new credentials: ES256 (-7) or EdDSA (-8). It must be offered by the server.</summary>
    public int Algorithm { get; set; } = CoseAlgorithm.ES256;
    /// <summary>pubKeyCredParams of the last create() call, in the order the server offered them.</summary>
    public int[] LastOfferedAlgorithms { get; private set; } = [];
    public Guid Aaguid { get; set; } = Guid.Parse("cb69481e-8ff7-4039-93ec-0a2729a154a8"); // a YubiKey 5 AAGUID
    public AttestationMode Attestation { get; set; } = AttestationMode.None;
    public TestAttestationCa? Ca { get; set; }
    /// <summary>AAGUID written into the attestation certificate; defaults to <see cref="Aaguid"/>.</summary>
    public Guid? CertificateAaguid { get; set; }
    public bool UserVerified { get; set; } = true;
    public bool UserPresent { get; set; } = true;
    public bool BackupEligible { get; set; }
    /// <summary>Set to false to simulate a clone: the counter stays where it is.</summary>
    public bool IncrementCounter { get; set; } = true;

    public int Count => _credentials.Count;

    // ------------------------------------------------------------------ navigator.credentials.create

    public string Create(string optionsJson)
    {
        var options = JsonNode.Parse(optionsJson)!;
        var challenge = options["challenge"]!.GetValue<string>();
        var rpId = options["rp"]!["id"]?.GetValue<string>() ?? new Uri(Origin).Host;
        var userHandle = Base64Url.DecodeFromChars(options["user"]!["id"]!.GetValue<string>());

        var excluded = options["excludeCredentials"]?.AsArray().Select(d => d!["id"]!.GetValue<string>()).ToHashSet() ?? [];
        if (_credentials.Any(c => c.RpId == rpId && excluded.Contains(B64(c.Id))))
            throw new InvalidOperationException("InvalidStateError: credential already registered");

        var algs = options["pubKeyCredParams"]!.AsArray().Select(p => p!["alg"]!.GetValue<int>()).ToArray();
        LastOfferedAlgorithms = algs;
        if (!algs.Contains(Algorithm)) throw new InvalidOperationException($"NotSupportedError: {Algorithm} not offered");

        var credential = new Credential(RandomNumberGenerator.GetBytes(32), CredentialKey.Create(Algorithm), userHandle, rpId);
        _credentials.Add(credential);

        var clientDataJson = ClientDataJson("webauthn.create", challenge);
        var authData = AuthData(rpId, credential, includeCredential: true);
        var attestationObject = BuildAttestationObject(authData, SHA256.HashData(clientDataJson), credential, rpId);

        return new JsonObject
        {
            ["id"] = B64(credential.Id),
            ["rawId"] = B64(credential.Id),
            ["type"] = "public-key",
            ["authenticatorAttachment"] = "cross-platform",
            ["clientExtensionResults"] = new JsonObject(),
            ["response"] = new JsonObject
            {
                ["clientDataJSON"] = B64(clientDataJson),
                ["attestationObject"] = B64(attestationObject),
                ["transports"] = new JsonArray("usb", "nfc"),
            },
        }.ToJsonString();
    }

    // ------------------------------------------------------------------ navigator.credentials.get

    public string Get(string optionsJson)
    {
        var options = JsonNode.Parse(optionsJson)!;
        var challenge = options["challenge"]!.GetValue<string>();
        var rpId = options["rpId"]?.GetValue<string>() ?? new Uri(Origin).Host;
        var allowed = options["allowCredentials"]?.AsArray().Select(d => d!["id"]!.GetValue<string>()).ToList() ?? [];

        var credential = _credentials.LastOrDefault(c => c.RpId == rpId && (allowed.Count == 0 || allowed.Contains(B64(c.Id))))
            ?? throw new InvalidOperationException("NotAllowedError: no matching credential");

        if (IncrementCounter) credential.SignCount++;
        var clientDataJson = ClientDataJson("webauthn.get", challenge);
        var authData = AuthData(rpId, credential, includeCredential: false);
        var signature = credential.Key.Sign([.. authData, .. SHA256.HashData(clientDataJson)]);

        return new JsonObject
        {
            ["id"] = B64(credential.Id),
            ["rawId"] = B64(credential.Id),
            ["type"] = "public-key",
            ["authenticatorAttachment"] = "cross-platform",
            ["clientExtensionResults"] = new JsonObject(),
            ["response"] = new JsonObject
            {
                ["clientDataJSON"] = B64(clientDataJson),
                ["authenticatorData"] = B64(authData),
                ["signature"] = B64(signature),
                ["userHandle"] = B64(credential.UserHandle),
            },
        }.ToJsonString();
    }

    // ------------------------------------------------------------------ encoding

    private byte[] ClientDataJson(string type, string challenge) => Encoding.UTF8.GetBytes(JsonSerializer.Serialize(new
    {
        type,
        challenge,
        origin = Origin,
        crossOrigin = false,
    }));

    private byte[] AuthData(string rpId, Credential credential, bool includeCredential)
    {
        var flags = (byte)((UserPresent ? 0x01 : 0) | (UserVerified ? 0x04 : 0) | (BackupEligible ? 0x08 : 0) | (includeCredential ? 0x40 : 0));
        var data = new List<byte>();
        data.AddRange(SHA256.HashData(Encoding.UTF8.GetBytes(rpId)));
        data.Add(flags);
        var counter = new byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(counter, credential.SignCount);
        data.AddRange(counter);

        if (includeCredential)
        {
            var aaguid = Attestation == AttestationMode.FidoU2f ? Guid.Empty : Aaguid;
            data.AddRange(aaguid.ToByteArray(bigEndian: true));
            var len = new byte[2];
            BinaryPrimitives.WriteUInt16BigEndian(len, (ushort)credential.Id.Length);
            data.AddRange(len);
            data.AddRange(credential.Id);
            data.AddRange(credential.Key.CoseKey);
        }
        return data.ToArray();
    }

    private byte[] BuildAttestationObject(byte[] authData, byte[] clientDataHash, Credential credential, string rpId)
    {
        var w = new CborWriter(CborConformanceMode.Lax);
        w.WriteStartMap(3);
        w.WriteTextString("fmt");
        w.WriteTextString(Attestation switch
        {
            AttestationMode.None => "none",
            AttestationMode.FidoU2f => "fido-u2f",
            _ => "packed",
        });
        w.WriteTextString("attStmt");
        switch (Attestation)
        {
            case AttestationMode.None:
                w.WriteStartMap(0);
                w.WriteEndMap();
                break;
            case AttestationMode.Self:
                w.WriteStartMap(2);
                w.WriteTextString("alg"); w.WriteInt32(credential.Key.Algorithm);
                w.WriteTextString("sig"); w.WriteByteString(credential.Key.Sign([.. authData, .. clientDataHash]));
                w.WriteEndMap();
                break;
            case AttestationMode.Packed:
            {
                var ca = Ca ?? throw new InvalidOperationException("Packed attestation needs a test CA.");
                var (cert, key) = ca.IssueAttestationCertificate(CertificateAaguid ?? Aaguid);
                w.WriteStartMap(3);
                w.WriteTextString("alg"); w.WriteInt32(-7);
                w.WriteTextString("sig"); w.WriteByteString(key.SignData([.. authData, .. clientDataHash], HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence));
                w.WriteTextString("x5c"); w.WriteStartArray(1); w.WriteByteString(cert.RawData); w.WriteEndArray();
                w.WriteEndMap();
                break;
            }
            case AttestationMode.FidoU2f:
            {
                var ca = Ca ?? throw new InvalidOperationException("fido-u2f attestation needs a test CA.");
                var (cert, key) = ca.IssueAttestationCertificate(aaguid: null);
                var ec = (credential.Key as EcCredentialKey)?.Key ?? throw new InvalidOperationException("fido-u2f needs an ES256 credential.");
                var q = ec.ExportParameters(false).Q;
                byte[] data = [0x00, .. SHA256.HashData(Encoding.UTF8.GetBytes(rpId)), .. clientDataHash, .. credential.Id, 0x04, .. q.X!, .. q.Y!];
                w.WriteStartMap(2);
                w.WriteTextString("sig"); w.WriteByteString(key.SignData(data, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence));
                w.WriteTextString("x5c"); w.WriteStartArray(1); w.WriteByteString(cert.RawData); w.WriteEndArray();
                w.WriteEndMap();
                break;
            }
        }
        w.WriteTextString("authData");
        w.WriteByteString(authData);
        w.WriteEndMap();
        return w.Encode();
    }

    public static string B64(ReadOnlySpan<byte> bytes) => Base64Url.EncodeToString(bytes);
}

/// <summary>A throwaway "vendor" root CA that issues FIDO attestation certificates, like Yubico's.</summary>
public sealed class TestAttestationCa
{
    private readonly ECDsa _rootKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    public X509Certificate2 Root { get; }

    public TestAttestationCa(string name = "Test Vendor FIDO Root CA")
    {
        var request = new CertificateRequest($"CN={name}", _rootKey, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));
        Root = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(10));
    }

    public (X509Certificate2 Certificate, ECDsa Key) IssueAttestationCertificate(Guid? aaguid, string ou = "Authenticator Attestation")
    {
        var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest($"CN=Test Key Serial 1234, OU={ou}, O=Test Vendor, C=DE", key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        if (aaguid is { } id)
        {
            var asn = new AsnWriter(AsnEncodingRules.DER);
            asn.WriteOctetString(id.ToByteArray(bigEndian: true));
            request.CertificateExtensions.Add(new X509Extension(AttestationVerifier.AaguidExtensionOid, asn.Encode(), false));
        }
        var serial = RandomNumberGenerator.GetBytes(8);
        using var signed = request.Create(Root, DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(5), serial);
        return (X509CertificateLoader.LoadCertificate(signed.RawData), key);
    }

    public string RootPem() => Root.ExportCertificatePem();
}

/// <summary>The private key of a software credential and its COSE public key.</summary>
public abstract class CredentialKey
{
    public abstract int Algorithm { get; }
    public abstract byte[] CoseKey { get; }
    /// <summary>Signs as an authenticator does: DER for ECDSA, raw R || S for EdDSA.</summary>
    public abstract byte[] Sign(byte[] data);

    public static CredentialKey Create(int alg) => alg switch
    {
        CoseAlgorithm.ES256 => new EcCredentialKey(ECDsa.Create(ECCurve.NamedCurves.nistP256)),
        CoseAlgorithm.EdDSA => new Ed25519CredentialKey(),
        _ => throw new NotSupportedException($"The software authenticator does not support algorithm {alg}."),
    };
}

public sealed class EcCredentialKey(ECDsa key) : CredentialKey
{
    public ECDsa Key => key;
    public override int Algorithm => CoseAlgorithm.ES256;
    public override byte[] CoseKey { get; } = Cose(key);
    public override byte[] Sign(byte[] data) => key.SignData(data, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);

    public static byte[] Cose(ECDsa key)
    {
        var p = key.ExportParameters(false);
        var w = new CborWriter(CborConformanceMode.Ctap2Canonical);
        w.WriteStartMap(5);
        w.WriteInt32(1); w.WriteInt32(2);     // kty: EC2
        w.WriteInt32(3); w.WriteInt32(-7);    // alg: ES256
        w.WriteInt32(-1); w.WriteInt32(1);    // crv: P-256
        w.WriteInt32(-2); w.WriteByteString(p.Q.X!);
        w.WriteInt32(-3); w.WriteByteString(p.Q.Y!);
        w.WriteEndMap();
        return w.Encode();
    }
}

/// <summary>
/// Ed25519 via BouncyCastle: an implementation independent of the server's own verifier (src/WebAuthn/Ed25519.cs),
/// so the tests check one against the other.
/// </summary>
public sealed class Ed25519CredentialKey : CredentialKey
{
    private readonly Org.BouncyCastle.Crypto.Parameters.Ed25519PrivateKeyParameters _key =
        new(new Org.BouncyCastle.Security.SecureRandom());

    public override int Algorithm => CoseAlgorithm.EdDSA;
    public byte[] PublicKey => _key.GeneratePublicKey().GetEncoded();
    public override byte[] CoseKey => Cose(PublicKey);

    public override byte[] Sign(byte[] data)
    {
        var signer = new Org.BouncyCastle.Crypto.Signers.Ed25519Signer();
        signer.Init(true, _key);
        signer.BlockUpdate(data, 0, data.Length);
        return signer.GenerateSignature();
    }

    public static byte[] Cose(byte[] publicKey)
    {
        var w = new CborWriter(CborConformanceMode.Ctap2Canonical);
        w.WriteStartMap(4);
        w.WriteInt32(1); w.WriteInt32(1);     // kty: OKP
        w.WriteInt32(3); w.WriteInt32(-8);    // alg: EdDSA
        w.WriteInt32(-1); w.WriteInt32(6);    // crv: Ed25519
        w.WriteInt32(-2); w.WriteByteString(publicKey);
        w.WriteEndMap();
        return w.Encode();
    }
}
