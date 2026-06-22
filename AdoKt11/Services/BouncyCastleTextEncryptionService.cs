using System.Security.Cryptography;
using System.Text;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Modes;
using Org.BouncyCastle.Crypto.Parameters;

namespace AdoKt11.Services;

public class BouncyCastleTextEncryptionService
{
	private const int SaltSize = 16;
	private const int NonceSize = 12;
	private const int KeySizeBits = 256;
	private const int TagSizeBits = 128;
	private const int Iterations = 120_000;

	public string Encrypt(string plainText, string passphrase)
	{
		ArgumentException.ThrowIfNullOrWhiteSpace(passphrase);

		var salt = RandomNumberGenerator.GetBytes(SaltSize);
		var nonce = RandomNumberGenerator.GetBytes(NonceSize);
		var key = DeriveKey(passphrase, salt);
		var plainBytes = Encoding.UTF8.GetBytes(plainText);

		var cipher = new GcmBlockCipher(new AesEngine());
		cipher.Init(true, new AeadParameters(new KeyParameter(key), TagSizeBits, nonce));

		var encryptedBytes = new byte[cipher.GetOutputSize(plainBytes.Length)];
		var encryptedLength = cipher.ProcessBytes(plainBytes, 0, plainBytes.Length, encryptedBytes, 0);
		encryptedLength += cipher.DoFinal(encryptedBytes, encryptedLength);

		var payload = new byte[SaltSize + NonceSize + encryptedLength];
		Buffer.BlockCopy(salt, 0, payload, 0, SaltSize);
		Buffer.BlockCopy(nonce, 0, payload, SaltSize, NonceSize);
		Buffer.BlockCopy(encryptedBytes, 0, payload, SaltSize + NonceSize, encryptedLength);

		CryptographicOperations.ZeroMemory(key);

		return Convert.ToBase64String(payload);
	}

	public string Decrypt(string cipherTextBase64, string passphrase)
	{
		ArgumentException.ThrowIfNullOrWhiteSpace(passphrase);

		var payload = Convert.FromBase64String(cipherTextBase64);
		if (payload.Length <= SaltSize + NonceSize)
		{
			throw new CryptographicException("Cipher text is incomplete.");
		}

		var salt = payload[..SaltSize];
		var nonce = payload[SaltSize..(SaltSize + NonceSize)];
		var cipherBytes = payload[(SaltSize + NonceSize)..];
		var key = DeriveKey(passphrase, salt);

		var cipher = new GcmBlockCipher(new AesEngine());
		cipher.Init(false, new AeadParameters(new KeyParameter(key), TagSizeBits, nonce));

		var decryptedBytes = new byte[cipher.GetOutputSize(cipherBytes.Length)];
		var decryptedLength = cipher.ProcessBytes(cipherBytes, 0, cipherBytes.Length, decryptedBytes, 0);
		decryptedLength += cipher.DoFinal(decryptedBytes, decryptedLength);

		CryptographicOperations.ZeroMemory(key);

		return Encoding.UTF8.GetString(decryptedBytes, 0, decryptedLength);
	}

	private static byte[] DeriveKey(string passphrase, byte[] salt)
	{
		var generator = new Pkcs5S2ParametersGenerator(new Sha256Digest());
		generator.Init(PbeParametersGenerator.Pkcs5PasswordToUtf8Bytes(passphrase), salt, Iterations);

		return ((KeyParameter)generator.GenerateDerivedMacParameters(KeySizeBits)).GetKey();
	}
}
