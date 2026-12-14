using System.Numerics;
using System.Security.Cryptography;

namespace WebAuthn;

/// <summary>
/// Ed25519 signature verification (RFC 8032 §5.1.7), written by hand because .NET has no Ed25519 API.
/// <para>
/// Only verification is implemented. All inputs (public key, message, signature) are public, so the
/// arithmetic does not need to be constant-time; it uses <see cref="BigInteger"/> for readability.
/// </para>
/// Points are kept in extended homogeneous coordinates (X:Y:Z:T) with x = X/Z, y = Y/Z, x*y = T/Z on the
/// twisted Edwards curve -x² + y² = 1 + d·x²·y² over GF(2^255 - 19) (RFC 8032 §5.1.4).
/// </summary>
public static class Ed25519
{
    public const int PublicKeySize = 32;
    public const int SignatureSize = 64;

    /// <summary>Field prime p = 2^255 - 19.</summary>
    private static readonly BigInteger P = BigInteger.Pow(2, 255) - 19;

    /// <summary>Group order L = 2^252 + 27742317777372353535851937790883648493.</summary>
    private static readonly BigInteger L = BigInteger.Pow(2, 252) + BigInteger.Parse("27742317777372353535851937790883648493");

    /// <summary>Curve constant d = -121665 / 121666.</summary>
    private static readonly BigInteger D = Mod(-121665 * Inverse(121666));
    private static readonly BigInteger D2 = Mod(2 * D);

    /// <summary>sqrt(-1) = 2^((p-1)/4), used when decoding points.</summary>
    private static readonly BigInteger SqrtMinusOne = BigInteger.ModPow(2, (P - 1) / 4, P);

    /// <summary>Base point B: y = 4/5, x even (RFC 8032 §5.1).</summary>
    private static readonly Point B = Decode(Encode(Mod(4 * Inverse(5)), xOdd: false))
        ?? throw new InvalidOperationException("Base point does not decode.");

    private static readonly Point Identity = new(0, 1, 1, 0);

    /// <summary>
    /// True if <paramref name="publicKey"/> is a valid encoding of a curve point that is usable as a public key:
    /// canonical y coordinate, on the curve, and not of small order (such keys would accept forged signatures).
    /// </summary>
    public static bool IsValidPublicKey(ReadOnlySpan<byte> publicKey) =>
        publicKey.Length == PublicKeySize && Decode(publicKey) is { } a && !IsSmallOrder(a);

    /// <summary>
    /// Verifies a PureEdDSA (Ed25519, no context, no prehash) signature as in RFC 8032 §5.1.7, using the
    /// cofactored equation [8][S]B = [8]R + [8][k]A that the RFC recommends.
    /// </summary>
    public static bool Verify(ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> message, ReadOnlySpan<byte> signature)
    {
        if (publicKey.Length != PublicKeySize || signature.Length != SignatureSize) return false;

        // 1. Decode R and A; S must be canonical (0 <= S < L), otherwise signatures would be malleable.
        var a = Decode(publicKey);
        var r = Decode(signature[..32]);
        if (a is null || r is null || IsSmallOrder(a)) return false;
        var s = FromLittleEndian(signature[32..]);
        if (s >= L) return false;

        // 2. k = SHA-512(dom2(F, C) || R || A || PH(M)) mod L; for Ed25519 dom2 is empty and PH is the identity.
        var hashInput = new byte[64 + message.Length];
        signature[..32].CopyTo(hashInput);
        publicKey.CopyTo(hashInput.AsSpan(32));
        message.CopyTo(hashInput.AsSpan(64));
        var k = FromLittleEndian(SHA512.HashData(hashInput)) % L;

        // 3. [8][S]B == [8]R + [8][k]A
        var left = MultiplyByCofactor(ScalarMultiply(s, B));
        var right = MultiplyByCofactor(Add(r, ScalarMultiply(k, a)));
        return AreEqual(left, right);
    }

    // ------------------------------------------------------------------ point encoding (§5.1.2, §5.1.3)

    private static byte[] Encode(BigInteger y, bool xOdd)
    {
        var bytes = new byte[32];
        y.TryWriteBytes(bytes, out _, isUnsigned: true, isBigEndian: false);
        if (xOdd) bytes[31] |= 0x80;
        return bytes;
    }

    /// <summary>Decodes a 32-byte point. Returns null if it is not a canonical encoding of a curve point.</summary>
    private static Point? Decode(ReadOnlySpan<byte> encoded)
    {
        Span<byte> bytes = stackalloc byte[32];
        encoded.CopyTo(bytes);
        var xOdd = (bytes[31] & 0x80) != 0;
        bytes[31] &= 0x7F;
        var y = FromLittleEndian(bytes);
        if (y >= P) return null; // non-canonical y

        // x² = (y² - 1) / (d·y² + 1)
        var y2 = y * y % P;
        var u = Mod(y2 - 1);
        var v = Mod(D * y2 + 1);

        // Candidate root x = u·v³·(u·v⁷)^((p-5)/8)
        var v3 = v * v % P * v % P;
        var v7 = v3 * v3 % P * v % P;
        var x = u * v3 % P * BigInteger.ModPow(u * v7 % P, (P - 5) / 8, P) % P;

        var vx2 = v * x % P * x % P;
        if (vx2 == u) { }
        else if (vx2 == Mod(-u)) x = x * SqrtMinusOne % P;
        else return null; // no square root: not on the curve

        if (x == 0 && xOdd) return null; // -0 is not a valid encoding
        if (x.IsEven == xOdd) x = P - x;

        return new Point(x, y, 1, x * y % P);
    }

    // ------------------------------------------------------------------ group operations (§5.1.4)

    private sealed record Point(BigInteger X, BigInteger Y, BigInteger Z, BigInteger T);

    private static Point Add(Point p, Point q)
    {
        var a = Mod((p.Y - p.X) * (q.Y - q.X));
        var b = (p.Y + p.X) * (q.Y + q.X) % P;
        var c = p.T * D2 % P * q.T % P;
        var d = 2 * p.Z * q.Z % P;
        var e = Mod(b - a);
        var f = Mod(d - c);
        var g = (d + c) % P;
        var h = (b + a) % P;
        return new Point(e * f % P, g * h % P, f * g % P, e * h % P);
    }

    private static Point Double(Point p)
    {
        var a = p.X * p.X % P;
        var b = p.Y * p.Y % P;
        var c = 2 * p.Z * p.Z % P;
        var h = (a + b) % P;
        var e = Mod(h - (p.X + p.Y) * (p.X + p.Y));
        var g = Mod(a - b);
        var f = Mod(c + g);
        return new Point(e * f % P, g * h % P, f * g % P, e * h % P);
    }

    /// <summary>Double-and-add, most significant bit first.</summary>
    private static Point ScalarMultiply(BigInteger scalar, Point p)
    {
        var result = Identity;
        for (var i = (int)scalar.GetBitLength() - 1; i >= 0; i--)
        {
            result = Double(result);
            if (!(scalar >> i).IsEven) result = Add(result, p);
        }
        return result;
    }

    private static Point MultiplyByCofactor(Point p) => Double(Double(Double(p)));

    /// <summary>A point of order 1, 2, 4 or 8 becomes the identity when multiplied by the cofactor 8.</summary>
    private static bool IsSmallOrder(Point p) => AreEqual(MultiplyByCofactor(p), Identity);

    /// <summary>Projective comparison: X1/Z1 == X2/Z2 and Y1/Z1 == Y2/Z2.</summary>
    private static bool AreEqual(Point p, Point q) =>
        p.X * q.Z % P == q.X * p.Z % P && p.Y * q.Z % P == q.Y * p.Z % P;

    // ------------------------------------------------------------------ field helpers

    private static BigInteger Mod(BigInteger x)
    {
        var r = x % P;
        return r.Sign < 0 ? r + P : r;
    }

    private static BigInteger Inverse(BigInteger x) => BigInteger.ModPow(Mod(x), P - 2, P);

    private static BigInteger FromLittleEndian(ReadOnlySpan<byte> bytes) => new(bytes, isUnsigned: true, isBigEndian: false);
}
