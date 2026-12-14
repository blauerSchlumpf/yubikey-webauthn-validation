using System.Formats.Cbor;
using System.Security.Cryptography;

namespace WebAuthn;

/// <summary>
/// A COSE_Key (RFC 9052 §7, RFC 9053) as used for WebAuthn credential public keys.
/// Supported: EC2 (P-256/384/521 with ES256/384/512), OKP (Ed25519 with EdDSA) and RSA (RS256/384/512, PS256).
/// </summary>
public sealed class CoseKey
{
    private const int KeyType = 1, Alg = 3;
    private const int KtyOkp = 1, KtyEc2 = 2, KtyRsa = 3;
    private const int CrvEd25519 = 6;

    public required byte[] Raw { get; init; }
    public required int Algorithm { get; init; }
    public ECParameters? EcParameters { get; private init; }
    public RSAParameters? RsaParameters { get; private init; }
    /// <summary>The 32-byte Ed25519 public key (RFC 8032 encoding) of an OKP key.</summary>
    public byte[]? Ed25519PublicKey { get; private init; }

    /// <summary>True for elliptic-curve algorithms (ECDSA and EdDSA).</summary>
    public bool IsEllipticCurve => Algorithm.IsEllipticCurve();

    public static bool IsSupported(int alg) => alg is CoseAlgorithm.ES256 or CoseAlgorithm.ES384 or CoseAlgorithm.ES512
        or CoseAlgorithm.EdDSA or CoseAlgorithm.RS256 or CoseAlgorithm.RS384 or CoseAlgorithm.RS512 or CoseAlgorithm.PS256;

    public static CoseKey Decode(byte[] bytes) => Decode(bytes, out _);

    /// <summary>Decodes one COSE_Key from the start of <paramref name="bytes"/>; <paramref name="length"/> is how many bytes it used.</summary>
    public static CoseKey Decode(ReadOnlyMemory<byte> bytes, out int length)
    {
        int? kty = null, alg = null, crv = null;
        byte[]? x = null, y = null, n = null, e = null;
        try
        {
            var reader = new CborReader(bytes, CborConformanceMode.Lax, allowMultipleRootLevelValues: true);
            var count = reader.ReadStartMap();
            for (var i = 0; count is null || i < count; i++)
            {
                if (count is null && reader.PeekState() == CborReaderState.EndMap) break;
                if (reader.PeekState() is not (CborReaderState.UnsignedInteger or CborReaderState.NegativeInteger))
                {
                    reader.SkipValue(); // text labels are allowed by COSE but not used by WebAuthn
                    reader.SkipValue();
                    continue;
                }
                var label = reader.ReadInt32();
                switch (label)
                {
                    case KeyType: kty = reader.ReadInt32(); break;
                    case Alg: alg = reader.ReadInt32(); break;
                    // -1/-2/-3 mean different things per key type, so read them generically and sort out below.
                    case -1 when reader.PeekState() is CborReaderState.UnsignedInteger or CborReaderState.NegativeInteger:
                        crv = reader.ReadInt32(); break;
                    case -1: n = reader.ReadByteString(); break;
                    case -2: x = reader.ReadByteString(); break;
                    case -3: y = reader.ReadByteString(); break;
                    default: reader.SkipValue(); break;
                }
            }
            reader.ReadEndMap();
            length = bytes.Length - reader.BytesRemaining;
        }
        catch (Exception ex) when (ex is CborContentException or InvalidOperationException or OverflowException)
        {
            throw new WebAuthnException("The credential public key is not a valid COSE_Key.", ex);
        }

        if (alg is null) throw new WebAuthnException("The credential public key has no algorithm.");
        if (!IsSupported(alg.Value)) throw new WebAuthnException($"Unsupported COSE algorithm {alg}.");

        var raw = bytes[..length].ToArray();
        switch (kty)
        {
            case KtyEc2:
            {
                if (!alg.Value.IsEcdsa()) throw new WebAuthnException("Key type EC2 does not match the algorithm.");
                var (curve, expectedCrv, size) = alg.Value switch
                {
                    CoseAlgorithm.ES256 => (ECCurve.NamedCurves.nistP256, 1, 32),
                    CoseAlgorithm.ES384 => (ECCurve.NamedCurves.nistP384, 2, 48),
                    _ => (ECCurve.NamedCurves.nistP521, 3, 66),
                };
                if (crv != expectedCrv) throw new WebAuthnException("The EC curve does not match the algorithm.");
                if (x?.Length != size || y?.Length != size) throw new WebAuthnException("EC point coordinates have the wrong length.");
                var parameters = new ECParameters { Curve = curve, Q = new ECPoint { X = x, Y = y } };
                // ImportParameters validates that the point is on the curve.
                try { using var probe = ECDsa.Create(parameters); }
                catch (CryptographicException ex) { throw new WebAuthnException("Invalid EC public key.", ex); }
                return new CoseKey { Raw = raw, Algorithm = alg.Value, EcParameters = parameters };
            }
            case KtyOkp:
            {
                // RFC 9053 §7.2: an OKP key has crv (-1) and x (-2) only. Ed448 is not supported.
                if (alg != CoseAlgorithm.EdDSA) throw new WebAuthnException("Key type OKP does not match the algorithm.");
                if (crv != CrvEd25519) throw new WebAuthnException("Only the Ed25519 curve is supported for EdDSA.");
                // Rejects off-curve points, non-canonical encodings and small-order points.
                if (x is null || !Ed25519.IsValidPublicKey(x)) throw new WebAuthnException("Invalid Ed25519 public key.");
                return new CoseKey { Raw = raw, Algorithm = alg.Value, Ed25519PublicKey = x };
            }
            case KtyRsa:
            {
                if (alg.Value.IsEllipticCurve()) throw new WebAuthnException("Key type RSA does not match the algorithm.");
                // For RSA, label -1 is the modulus (a byte string) and -2 the exponent.
                if (n is null || x is null) throw new WebAuthnException("RSA key is incomplete.");
                e = x;
                if (n.Length < 256) throw new WebAuthnException("RSA keys must be at least 2048 bits.");
                return new CoseKey { Raw = raw, Algorithm = alg.Value, RsaParameters = new RSAParameters { Modulus = n, Exponent = e } };
            }
            default:
                throw new WebAuthnException($"Unsupported COSE key type {kty}.");
        }
    }

    /// <summary>
    /// Verifies a WebAuthn signature. ECDSA signatures are ASN.1 DER encoded (§6.5.6); EdDSA signatures are the
    /// raw 64 bytes R || S (RFC 8032).
    /// </summary>
    public bool Verify(ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature)
    {
        if (Ed25519PublicKey is { } ed) return Ed25519.Verify(ed, data, signature);
        try
        {
            if (EcParameters is { } ec)
            {
                using var ecdsa = ECDsa.Create(ec);
                return ecdsa.VerifyData(data, signature, Algorithm.HashAlgorithm(), DSASignatureFormat.Rfc3279DerSequence);
            }
            using var rsa = RSA.Create(RsaParameters!.Value);
            var padding = Algorithm == CoseAlgorithm.PS256 ? RSASignaturePadding.Pss : RSASignaturePadding.Pkcs1;
            return rsa.VerifyData(data, signature, Algorithm.HashAlgorithm(), padding);
        }
        catch (CryptographicException)
        {
            return false;
        }
    }
}

internal static class CoseAlgorithmExtensions
{
    public static bool IsEcdsa(this int alg) => alg is CoseAlgorithm.ES256 or CoseAlgorithm.ES384 or CoseAlgorithm.ES512;

    public static bool IsEllipticCurve(this int alg) => alg.IsEcdsa() || alg == CoseAlgorithm.EdDSA;

    /// <summary>The hash for ECDSA and RSA. EdDSA hashes internally (SHA-512) and has no separate hash.</summary>
    public static HashAlgorithmName HashAlgorithm(this int alg) => alg switch
    {
        CoseAlgorithm.ES256 or CoseAlgorithm.RS256 or CoseAlgorithm.PS256 => HashAlgorithmName.SHA256,
        CoseAlgorithm.ES384 or CoseAlgorithm.RS384 => HashAlgorithmName.SHA384,
        CoseAlgorithm.ES512 or CoseAlgorithm.RS512 => HashAlgorithmName.SHA512,
        _ => throw new WebAuthnException($"Unsupported COSE algorithm {alg}."),
    };
}
