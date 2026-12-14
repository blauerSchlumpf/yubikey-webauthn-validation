using System.Formats.Asn1;
using System.Formats.Cbor;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace WebAuthn;

/// <summary>The decoded attestationObject: <c>{ "fmt": text, "attStmt": map, "authData": bytes }</c>.</summary>
public sealed record AttestationObject(string Format, AttestationStatement Statement, byte[] AuthData)
{
    public static AttestationObject Parse(byte[] cbor)
    {
        try
        {
            var reader = new CborReader(cbor, CborConformanceMode.Lax);
            string? fmt = null;
            AttestationStatement? stmt = null;
            byte[]? authData = null;

            var count = reader.ReadStartMap();
            for (var i = 0; count is null || i < count; i++)
            {
                if (count is null && reader.PeekState() == CborReaderState.EndMap) break;
                switch (reader.ReadTextString())
                {
                    case "fmt": fmt = reader.ReadTextString(); break;
                    case "attStmt": stmt = AttestationStatement.Read(reader); break;
                    case "authData": authData = reader.ReadByteString(); break;
                    default: reader.SkipValue(); break;
                }
            }
            reader.ReadEndMap();

            if (fmt is null || stmt is null || authData is null)
                throw new WebAuthnException("attestationObject is missing fmt, attStmt or authData.");
            return new AttestationObject(fmt, stmt, authData);
        }
        catch (Exception e) when (e is CborContentException or InvalidOperationException or OverflowException)
        {
            throw new WebAuthnException("attestationObject is not valid CBOR.", e);
        }
    }
}

/// <summary>The fields of attStmt used by the "packed" and "fido-u2f" formats.</summary>
public sealed record AttestationStatement(int EntryCount, int? Alg, byte[]? Sig, byte[][]? X5c)
{
    internal static AttestationStatement Read(CborReader reader)
    {
        int? alg = null;
        byte[]? sig = null;
        byte[][]? x5c = null;
        var entries = 0;

        var count = reader.ReadStartMap();
        for (var i = 0; count is null || i < count; i++)
        {
            if (count is null && reader.PeekState() == CborReaderState.EndMap) break;
            entries++;
            if (reader.PeekState() != CborReaderState.TextString)
            {
                reader.SkipValue();
                reader.SkipValue();
                continue;
            }
            switch (reader.ReadTextString())
            {
                case "alg": alg = reader.ReadInt32(); break;
                case "sig": sig = reader.ReadByteString(); break;
                case "x5c":
                    var certs = new List<byte[]>();
                    reader.ReadStartArray();
                    while (reader.PeekState() != CborReaderState.EndArray) certs.Add(reader.ReadByteString());
                    reader.ReadEndArray();
                    x5c = certs.ToArray();
                    break;
                default: reader.SkipValue(); break;
            }
        }
        reader.ReadEndMap();
        return new AttestationStatement(entries, alg, sig, x5c);
    }
}

public sealed record AttestationVerification(AttestationType Type, bool Trusted, X509Certificate2? Certificate);

/// <summary>Attestation statement verification (WebAuthn §8) and trust evaluation (§7.1 steps 21-23).</summary>
public static class AttestationVerifier
{
    /// <summary>id-fido-gen-ce-aaguid: the AAGUID inside a FIDO2 attestation certificate.</summary>
    public const string AaguidExtensionOid = "1.3.6.1.4.1.45724.1.1.4";

    private const string OidCountry = "2.5.4.6", OidOrganization = "2.5.4.10", OidOrgUnit = "2.5.4.11", OidCommonName = "2.5.4.3";

    public static AttestationVerification Verify(
        AttestationObject attestation, AuthenticatorData authData, byte[] clientDataHash, WebAuthnOptions options, DateTimeOffset now)
    {
        var (type, certs) = attestation.Format switch
        {
            "none" => VerifyNone(attestation.Statement),
            "packed" => VerifyPacked(attestation.Statement, authData, clientDataHash),
            "fido-u2f" => VerifyFidoU2f(attestation.Statement, authData, clientDataHash),
            // tpm, android-key, apple, ... are not implemented. They are treated like "none": accepted when trust is
            // not required, never reported as trusted.
            _ => (AttestationType.None, Array.Empty<X509Certificate2>()),
        };

        var trusted = type == AttestationType.Basic && IsChainTrusted(certs, options, now);
        return new AttestationVerification(type, trusted, certs.FirstOrDefault());
    }

    private static (AttestationType, X509Certificate2[]) VerifyNone(AttestationStatement stmt)
    {
        if (stmt.EntryCount != 0) throw new WebAuthnException("\"none\" attestation must have an empty attStmt.");
        return (AttestationType.None, []);
    }

    /// <summary>§8.2 Packed attestation (what YubiKeys and most security keys use).</summary>
    private static (AttestationType, X509Certificate2[]) VerifyPacked(AttestationStatement stmt, AuthenticatorData authData, byte[] clientDataHash)
    {
        if (stmt.Alg is not { } alg || stmt.Sig is not { } sig)
            throw new WebAuthnException("Packed attestation needs alg and sig.");
        var signedData = Concat(authData.Raw, clientDataHash);

        if (stmt.X5c is null)
        {
            // Self attestation: signed with the credential's own key.
            if (alg != authData.CredentialPublicKey!.Algorithm)
                throw new WebAuthnException("Self attestation algorithm does not match the credential key.");
            if (!authData.CredentialPublicKey.Verify(signedData, sig))
                throw new WebAuthnException("Self attestation signature is invalid.");
            return (AttestationType.Self, []);
        }

        var certs = LoadCertificates(stmt.X5c);
        var leaf = certs[0];
        if (!VerifyWithCertificate(leaf, alg, signedData, sig))
            throw new WebAuthnException("Packed attestation signature is invalid.");

        // §8.2.1 Certificate requirements
        if (leaf.Version != 3) throw new WebAuthnException("Attestation certificate must be X.509 v3.");
        var subject = SubjectAttributes(leaf);
        if (!subject.TryGetValue(OidCountry, out _) || !subject.TryGetValue(OidOrganization, out _) || !subject.TryGetValue(OidCommonName, out _)
            || !subject.TryGetValue(OidOrgUnit, out var ou) || ou != "Authenticator Attestation")
            throw new WebAuthnException("Attestation certificate subject does not meet the packed format requirements.");
        if (leaf.Extensions.OfType<X509BasicConstraintsExtension>().Any(b => b.CertificateAuthority))
            throw new WebAuthnException("Attestation certificate must not be a CA.");

        var aaguidExtension = leaf.Extensions[AaguidExtensionOid];
        if (aaguidExtension is not null)
        {
            if (aaguidExtension.Critical) throw new WebAuthnException("The AAGUID extension must not be critical.");
            var certAaguid = ReadAaguidExtension(aaguidExtension.RawData);
            if (certAaguid != authData.Aaguid)
                throw new WebAuthnException("AAGUID in the attestation certificate does not match the authenticator data.");
        }

        return (AttestationType.Basic, certs);
    }

    /// <summary>§8.6 FIDO U2F attestation (older U2F-only keys, e.g. the first Yubico Security Keys).</summary>
    private static (AttestationType, X509Certificate2[]) VerifyFidoU2f(AttestationStatement stmt, AuthenticatorData authData, byte[] clientDataHash)
    {
        if (stmt.Sig is not { } sig || stmt.X5c is not { Length: 1 })
            throw new WebAuthnException("fido-u2f attestation needs sig and exactly one certificate.");
        var certs = LoadCertificates(stmt.X5c);
        using var certKey = certs[0].GetECDsaPublicKey();
        if (certKey is null || certKey.KeySize != 256) throw new WebAuthnException("fido-u2f attestation certificate must have a P-256 key.");

        var key = authData.CredentialPublicKey!;
        if (key.Algorithm != CoseAlgorithm.ES256) throw new WebAuthnException("fido-u2f credentials must be ES256.");
        var q = key.EcParameters!.Value.Q;
        byte[] publicKeyU2F = [0x04, .. q.X!, .. q.Y!];

        byte[] verificationData = [0x00, .. authData.RpIdHash, .. clientDataHash, .. authData.CredentialId!, .. publicKeyU2F];
        if (!certKey.VerifyData(verificationData, sig, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence))
            throw new WebAuthnException("fido-u2f attestation signature is invalid.");
        return (AttestationType.Basic, certs);
    }

    /// <summary>Builds a chain from the attestation certificate to one of the configured roots.</summary>
    private static bool IsChainTrusted(X509Certificate2[] certs, WebAuthnOptions options, DateTimeOffset now)
    {
        if (certs.Length == 0 || options.TrustAnchors.Count == 0) return false;

        using var chain = new X509Chain();
        chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        chain.ChainPolicy.CustomTrustStore.AddRange(options.TrustAnchors);
        chain.ChainPolicy.ExtraStore.AddRange(certs[1..]);
        chain.ChainPolicy.ExtraStore.AddRange(options.Intermediates);
        // Attestation certificates have no CRL / OCSP endpoints; revocation is handled through FIDO metadata instead.
        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        chain.ChainPolicy.DisableCertificateDownloads = true;
        chain.ChainPolicy.VerificationTime = now.UtcDateTime;
        chain.ChainPolicy.VerificationTimeIgnored = false;

        return chain.Build(certs[0]);
    }

    private static bool VerifyWithCertificate(X509Certificate2 cert, int alg, byte[] data, byte[] sig)
    {
        // Attestation certificates of security keys (YubiKey included) use ECDSA or RSA, even for EdDSA credentials.
        if (!CoseKey.IsSupported(alg) || alg == CoseAlgorithm.EdDSA)
            throw new WebAuthnException($"Unsupported attestation algorithm {alg}.");
        var hash = alg.HashAlgorithm();
        if (alg.IsEcdsa())
        {
            using var ec = cert.GetECDsaPublicKey() ?? throw new WebAuthnException("Attestation certificate key does not match alg.");
            return ec.VerifyData(data, sig, hash, DSASignatureFormat.Rfc3279DerSequence);
        }
        using var rsa = cert.GetRSAPublicKey() ?? throw new WebAuthnException("Attestation certificate key does not match alg.");
        return rsa.VerifyData(data, sig, hash, alg == CoseAlgorithm.PS256 ? RSASignaturePadding.Pss : RSASignaturePadding.Pkcs1);
    }

    private static X509Certificate2[] LoadCertificates(byte[][] der)
    {
        if (der.Length == 0) throw new WebAuthnException("x5c is empty.");
        try { return der.Select(d => X509CertificateLoader.LoadCertificate(d)).ToArray(); }
        catch (CryptographicException e) { throw new WebAuthnException("x5c contains an invalid certificate.", e); }
    }

    private static Dictionary<string, string> SubjectAttributes(X509Certificate2 cert)
    {
        var result = new Dictionary<string, string>();
        foreach (var rdn in cert.SubjectName.EnumerateRelativeDistinguishedNames())
        {
            if (rdn.HasMultipleElements) continue;
            var oid = rdn.GetSingleElementType().Value;
            var value = rdn.GetSingleElementValue();
            if (oid is not null && value is not null) result[oid] = value;
        }
        return result;
    }

    /// <summary>The extension value is an OCTET STRING containing the 16 AAGUID bytes.</summary>
    public static Guid ReadAaguidExtension(byte[] rawData)
    {
        try
        {
            var bytes = AsnDecoder.ReadOctetString(rawData, AsnEncodingRules.DER, out var consumed);
            if (consumed != rawData.Length || bytes.Length != 16) throw new WebAuthnException("Malformed AAGUID extension.");
            return new Guid(bytes, bigEndian: true);
        }
        catch (AsnContentException e)
        {
            throw new WebAuthnException("Malformed AAGUID extension.", e);
        }
    }

    private static byte[] Concat(byte[] a, byte[] b) => [.. a, .. b];
}
