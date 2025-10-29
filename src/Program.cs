using System.Text;
using Renci.SshNet;

const string host = "localhost";
const int port = 2222;
const string username = "demouser";
const string remoteDirectory = "inbox";


var privateKeyContent = File.ReadAllText(Path.GetFullPath("keys/key_ed25519"));
var privateKeyContentBytes =Encoding.UTF8.GetBytes(privateKeyContent);

// var privateKeyContent = File.ReadAllText(Path.GetFullPath("keys/key_ed25519.b64"));
// var privateKeyContentBytes = Convert.FromBase64String(privateKeyContent);

var password = File.ReadAllText(Path.GetFullPath("keys/password.txt"));


var privateKey = new PrivateKeyFile(
	new MemoryStream(privateKeyContentBytes),
	password);

var authentication = new PrivateKeyAuthenticationMethod(
	username,
	privateKey);

var connectionInfo = new ConnectionInfo(
	host,
	port,
	username,
	authentication).RemoveDeprecatedAlgorithms();


using var client = new SftpClient(connectionInfo);

// CRITICAL SECURITY: Validate host key to prevent MITM attacks
var expectedFingerprint = File.ReadAllText(Path.GetFullPath("keys/fingerprint.md5"));

// client.HostKeyReceived += (sender, e) =>
// {
// 	// // Calculate SHA256 fingerprint (same format as ssh-keygen -E sha256)
// 	// using var sha256 = System.Security.Cryptography.SHA256.Create();
// 	// var hash = sha256.ComputeHash(e.HostKey);
// 	// var fingerprint = "SHA256:" + Convert.ToBase64String(hash).TrimEnd('=');

// 	// Console.WriteLine($"Server fingerprint: {fingerprint}");
// 	var fingerprint = BitConverter.ToString(e.FingerPrint).Replace("-", ":");
// 	Console.WriteLine($"Server fingerprint: {fingerprint}");

// 	if (!fingerprint.Equals(expectedFingerprint, StringComparison.OrdinalIgnoreCase))
// 	{
// 		Console.WriteLine($"WARNING: Host key mismatch!");
// 		Console.WriteLine($"Expected: {expectedFingerprint}");
// 		Console.WriteLine($"Received: {fingerprint}");
// 		e.CanTrust = false; // Reject connection
// 	}
// 	else
// 	{
// 		Console.WriteLine("Host key verified successfully.");
// 		e.CanTrust = true;
// 	}
// };

client.Connect();

var now = DateTime.UtcNow;
var fileContent = $"Hello, World!{Environment.NewLine}The current time is: {now:yyyy-MM-dd HH:mm:ss}";
using var memoryStream = new MemoryStream(Encoding.UTF8.GetBytes(fileContent));

var filePath = $"{remoteDirectory}/{now:yyyyMMddHHmmss}.txt";

client.UploadFile(
	memoryStream,
	filePath,
	(call) => Console.WriteLine($"Uploading: {call}"));

var list = client.ListDirectory("");
foreach (var entry in list)
{
	Console.WriteLine(entry.FullName);
}

client.Disconnect();

Console.WriteLine($"File uploaded successfully for user: {username} - {filePath}");

Console.WriteLine("File uploaded successfully!");
Console.ReadLine();



public static class SshNetExtensions
{
	// Whitelist of SECURE algorithms (OpenSSH 8.0+ recommendations)
	private static readonly HashSet<string> _secureHostKeyAlgorithms = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
	{
		"ssh-ed25519",
		"ecdsa-sha2-nistp256",
		"ecdsa-sha2-nistp384",
		"ecdsa-sha2-nistp521",
		"rsa-sha2-256",
		"rsa-sha2-512"
	};

	private static readonly HashSet<string> _secureEncryptionAlgorithms = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
	{
		"aes256-gcm@openssh.com",
		"aes128-gcm@openssh.com",
		"aes256-ctr",
		"aes192-ctr",
		"aes128-ctr"
	};

	private static readonly HashSet<string> _secureHmacAlgorithms = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
	{
		"hmac-sha2-256",
		"hmac-sha2-512",
		"hmac-sha2-256-etm@openssh.com",
		"hmac-sha2-512-etm@openssh.com"
	};

	private static readonly HashSet<string> _secureKeyExchangeAlgorithms = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
	{
		"curve25519-sha256",
		"curve25519-sha256@libssh.org",
		"ecdh-sha2-nistp256",
		"ecdh-sha2-nistp384",
		"ecdh-sha2-nistp521",
		"diffie-hellman-group16-sha512",
		"diffie-hellman-group18-sha512",
		"diffie-hellman-group-exchange-sha256"
	};


	public static ConnectionInfo RemoveDeprecatedAlgorithms(this ConnectionInfo connectionInfo)
	{
		FilterAlgorithms(connectionInfo.HostKeyAlgorithms, _secureHostKeyAlgorithms);
		FilterAlgorithms(connectionInfo.Encryptions, _secureEncryptionAlgorithms);
		FilterAlgorithms(connectionInfo.HmacAlgorithms, _secureHmacAlgorithms);
		FilterAlgorithms(connectionInfo.KeyExchangeAlgorithms, _secureKeyExchangeAlgorithms);

		return connectionInfo;

		static void FilterAlgorithms<T>(IDictionary<string, T> algorithms, HashSet<string> secureList)
		{
			var removed = algorithms.Keys
				.Where(k => !secureList.Contains(k))
				.ToList();

			foreach (var algorithm in removed)
			{
				algorithms.Remove(algorithm);
			}

			if (algorithms.Count == 0)
			{
				throw new InvalidOperationException("SECURITY ERROR: No secure algorithms available after filtering. The server may not support modern encryption standards.");
			}
		}
	}
}
