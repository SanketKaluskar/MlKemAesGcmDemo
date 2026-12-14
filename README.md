# Motivation

The growing scale of AI-assisted probing and reconnaissance across the industry reinforces the need to revisit the cryptography we rely on. The future threat from quantum computing makes this even more important. NIST has published PQC standards and recommends transitioning to quantum-resistant algorithms.
This is the first in a series exploring PQC capabilities using C# and .NET 11.

This particular exploration combines:
- ML-KEM-768 (NIST FIPS 203) for post-quantum key exchange.
- HKDF-SHA-256 for key derivation.
- AES-256-GCM for authenticated encryption.

I'm replacing an operation vulnerable to quantum computing (key exchange) with a post-quantum alternative, while continuing to use classical cryptography for the remaining operations.
I'll explore other PQC capabilities in subsequent examples.

# PQC Key Establishment + AES-GCM
A minimal C#/.NET 11 demonstration combining:

- **ML-KEM-768 (NIST FIPS 203):** Post-quantum key exchange.
- **HKDF-SHA-256:** Symmetric key derivation.
- **AES-256-GCM:** Authenticated encryption.

Demonstrates key generation, encapsulation, decapsulation, encryption, and decryption.

**Environment:** Windows 11 x64, .NET 11. ML-KEM availability depends on the platform and cryptographic provider.

![Interaction](MlKemHkdfAesGcmSequence.png)

## Run

```
# Windows Developer Command Prompt
dotnet new console -n MlKemAesGcmDemo -f net11.0
cd MlKemAesGcmDemo
# Replace Program.cs with the below source code.
dotnet run
```

```
# Program.cs
using System.Security.Cryptography;
using System.Text;

// Demo of hybrid post-quantum key establishment + classical AEAD.
// ML-KEM-768 (FIPS 203) for key encapsulation → HKDF-SHA-256 → AES-256-GCM.
// Sizes for ML-KEM-768 (NIST FIPS 203 Table 3):
//   encapsulation key 1184 B, decapsulation key 2400 B,
//   ciphertext 1088 B, shared secret 32 B.

if (!MLKem.IsSupported)
{
    throw new PlatformNotSupportedException("ML-KEM is not available on this platform.");
}

// 1. Bob (recipient) generates a key pair. Only the encapsulation (public) key is ever shared.
using MLKem bob = MLKem.GenerateKey(MLKemAlgorithm.MLKem768);
byte[] bobEncapsulationKey = bob.ExportEncapsulationKey();   // public, shareable

// 2. Alice imports Bob's public encapsulation key and encapsulates.
using MLKem aliceViewOfBob = MLKem.ImportEncapsulationKey(MLKemAlgorithm.MLKem768, bobEncapsulationKey);
aliceViewOfBob.Encapsulate(out byte[] kemCiphertext, out byte[] aliceSharedSecret);

// 3. Bob decapsulates the ciphertext with his private key.
byte[] bobSharedSecret = bob.Decapsulate(kemCiphertext);

// Sanity-check (constant-time).
bool secretsMatch = CryptographicOperations.FixedTimeEquals(aliceSharedSecret, bobSharedSecret);
Console.WriteLine($"Shared secrets match: {secretsMatch}");

// 4. Both sides derive an AES-256 key with HKDF.
// salt and info are public and MUST be identical on both ends.
byte[] salt = RandomNumberGenerator.GetBytes(16);
byte[] info = Encoding.UTF8.GetBytes("CryptoInPractice/demo/v1;purpose=message-encryption");

byte[] aliceAesKey = HKDF.DeriveKey(HashAlgorithmName.SHA256, aliceSharedSecret, outputLength: 32, salt, info);
byte[] bobAesKey = HKDF.DeriveKey(HashAlgorithmName.SHA256, bobSharedSecret, outputLength: 32, salt, info);

// 5. Alice encrypts with AES-256-GCM, a classical AEAD scheme.
byte[] plaintext = Encoding.UTF8.GetBytes("Hybrid PQC. Post-quantum key exchange + classical AEAD.");
byte[] nonce = RandomNumberGenerator.GetBytes(AesGcm.NonceByteSizes.MaxSize); // 12 bytes
byte[] ciphertext = new byte[plaintext.Length];
byte[] tag = new byte[AesGcm.TagByteSizes.MaxSize]; // 16 bytes

// Associated data is authenticated but not encrypted.
// Bind protocol headers / context here in a real system.
byte[] aad = Encoding.UTF8.GetBytes("message-v1");

using (var aes = new AesGcm(aliceAesKey, tag.Length))
{
    aes.Encrypt(nonce, plaintext, ciphertext, tag, aad);
}

// 6. Bob authenticates and decrypts.
byte[] recovered = new byte[ciphertext.Length];

using (var aes = new AesGcm(bobAesKey, tag.Length))
{
    aes.Decrypt(nonce, ciphertext, tag, recovered, aad);
}

Console.WriteLine(Encoding.UTF8.GetString(recovered));

// 7. Explicitly zero sensitive material.
CryptographicOperations.ZeroMemory(aliceSharedSecret);
CryptographicOperations.ZeroMemory(bobSharedSecret);
CryptographicOperations.ZeroMemory(aliceAesKey);
CryptographicOperations.ZeroMemory(bobAesKey);
```

## References

- [NIST FIPS 203 — ML-KEM](https://csrc.nist.gov/pubs/fips/203/final)
- [Microsoft Learn — MLKem](https://learn.microsoft.com/dotnet/api/system.security.cryptography.mlkem)
