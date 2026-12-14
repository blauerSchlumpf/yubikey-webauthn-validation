using System.Security.Cryptography;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;

namespace WebAuthn.Tests;

/// <summary>The hand-written Ed25519 verifier against RFC 8032 test vectors and against BouncyCastle.</summary>
public class Ed25519Tests
{
    // RFC 8032 §7.1, TEST 1-3: (secret key, public key, message, signature)
    public static TheoryData<string, string, string, string> Rfc8032Vectors => new()
    {
        {
            "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
            "",
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
        },
        {
            "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
            "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
            "72",
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"
        },
        {
            "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
            "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
            "af82",
            "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a"
        },
    };

    [Theory]
    [MemberData(nameof(Rfc8032Vectors))]
    public void Verifies_the_RFC_8032_test_vectors(string secret, string publicKey, string message, string signature)
    {
        // The vectors themselves are checked against BouncyCastle, so a typo here cannot make the test pass.
        var key = new Ed25519PrivateKeyParameters(Convert.FromHexString(secret));
        Assert.Equal(publicKey, Convert.ToHexStringLower(key.GeneratePublicKey().GetEncoded()));
        Assert.Equal(signature, Convert.ToHexStringLower(BcSign(key, Convert.FromHexString(message))));

        Assert.True(Ed25519.Verify(Convert.FromHexString(publicKey), Convert.FromHexString(message), Convert.FromHexString(signature)));
        Assert.False(Ed25519.Verify(Convert.FromHexString(publicKey), [.. Convert.FromHexString(message), 0], Convert.FromHexString(signature)));
    }

    [Fact]
    public void Agrees_with_BouncyCastle_on_random_keys_and_messages()
    {
        for (var i = 0; i < 50; i++)
        {
            var key = new Ed25519PrivateKeyParameters(new Org.BouncyCastle.Security.SecureRandom());
            var publicKey = key.GeneratePublicKey().GetEncoded();
            var message = RandomNumberGenerator.GetBytes(i * 7);
            var signature = BcSign(key, message);

            Assert.True(Ed25519.IsValidPublicKey(publicKey));
            Assert.True(Ed25519.Verify(publicKey, message, signature));

            // Any flipped bit in the signature or message breaks it.
            var bad = signature.ToArray();
            bad[RandomNumberGenerator.GetInt32(64)] ^= (byte)(1 << RandomNumberGenerator.GetInt32(8));
            Assert.False(Ed25519.Verify(publicKey, message, bad));
            if (message.Length > 0)
            {
                var badMessage = message.ToArray();
                badMessage[0] ^= 1;
                Assert.False(Ed25519.Verify(publicKey, badMessage, signature));
            }
        }
    }

    [Fact]
    public void Rejects_a_non_canonical_S()
    {
        // S + L verifies with the same equation, but RFC 8032 requires S < L (prevents signature malleability).
        var key = new Ed25519PrivateKeyParameters(new Org.BouncyCastle.Security.SecureRandom());
        var publicKey = key.GeneratePublicKey().GetEncoded();
        var signature = BcSign(key, "hello"u8.ToArray());

        var l = System.Numerics.BigInteger.Pow(2, 252) + System.Numerics.BigInteger.Parse("27742317777372353535851937790883648493");
        var s = new System.Numerics.BigInteger(signature.AsSpan(32), isUnsigned: true) + l;
        var malleable = signature.ToArray();
        s.TryWriteBytes(malleable.AsSpan(32), out _, isUnsigned: true);

        Assert.False(Ed25519.Verify(publicKey, "hello"u8, malleable));
    }

    [Theory]
    [InlineData("0100000000000000000000000000000000000000000000000000000000000000")] // identity (0, 1): small order
    [InlineData("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f")] // (0, -1): order 2
    [InlineData("edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f")] // y = p: not canonical
    [InlineData("0200000000000000000000000000000000000000000000000000000000000000")] // y = 2: not on the curve
    [InlineData("0000000000000000000000000000000000000000000000000000000000000080")] // x = -0
    [InlineData("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f70751")]   // 31 bytes
    public void Rejects_invalid_and_weak_public_keys(string hex)
    {
        Assert.False(Ed25519.IsValidPublicKey(Convert.FromHexString(hex)));
    }

    [Fact]
    public void A_small_order_key_cannot_be_used_to_forge_signatures()
    {
        // With A = identity, [k]A vanishes; R = identity and S = 0 would "verify" for every message without the check.
        var identity = Convert.FromHexString("0100000000000000000000000000000000000000000000000000000000000000");
        byte[] forged = [.. identity, .. new byte[32]];
        Assert.False(Ed25519.Verify(identity, "any message"u8, forged));
    }

    private static byte[] BcSign(Ed25519PrivateKeyParameters key, byte[] message)
    {
        var signer = new Ed25519Signer();
        signer.Init(true, key);
        signer.BlockUpdate(message, 0, message.Length);
        return signer.GenerateSignature();
    }
}
