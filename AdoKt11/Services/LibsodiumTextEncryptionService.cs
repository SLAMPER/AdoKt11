using System.Security.Cryptography;
using System.Text;
using Sodium;

namespace AdoKt11.Services;

public class LibsodiumTextEncryptionService
{
	private const int SaltSize = 16;
	private const int NonceSize = 24;
	private const int KeySize = 32;

	public string Encrypt(string plainText, string passphrase)
	{
		ArgumentException.ThrowIfNullOrWhiteSpace(passphrase);

		var salt = PasswordHash.ArgonGenerateSalt();
		var nonce = SecretBox.GenerateNonce();
		var key = DeriveKey(passphrase, salt);
		var cipherBytes = SecretBox.Create(Encoding.UTF8.GetBytes(plainText), nonce, key);

		var payload = new byte[SaltSize + NonceSize + cipherBytes.Length];
		Buffer.BlockCopy(salt, 0, payload, 0, SaltSize);
		Buffer.BlockCopy(nonce, 0, payload, SaltSize, NonceSize);
		Buffer.BlockCopy(cipherBytes, 0, payload, SaltSize + NonceSize, cipherBytes.Length);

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
		var plainBytes = SecretBox.Open(cipherBytes, nonce, key);

		CryptographicOperations.ZeroMemory(key);

		return Encoding.UTF8.GetString(plainBytes);
	}

	private static byte[] DeriveKey(string passphrase, byte[] salt)
	{
		return PasswordHash.ArgonHashBinary(
			Encoding.UTF8.GetBytes(passphrase),
			salt,
			PasswordHash.StrengthArgon.Interactive,
			KeySize,
			PasswordHash.ArgonAlgorithm.Argon_2ID13
		);
	}
}
