// Import Node.js built-in modules for building the HTTP server and handling cryptography
import { createServer } from "node:http";
import { parse } from "node:url";
// scrypt: Memory-hard password hashing function resistant to GPU/ASIC attacks
// randomBytes: Cryptographically secure random number generator (CSPRNG)
// timingSafeEqual: Constant-time comparison to prevent timing attacks
import {
  scrypt,
  randomBytes,
  timingSafeEqual,
  createCipheriv,
  createDecipheriv,
} from "node:crypto";
import { promisify } from "node:util";

// Convert scrypt from callback-based to Promise-based for easier async/await usage
const scryptAsync = promisify(scrypt);

// Server configuration
const PORT = 3001;

// SECURITY IMPROVEMENT #1: Use environment variables for secrets
// In production, these would be loaded from secure environment variables or key management systems
// Never hardcode secrets in source code - use .env files (excluded from git) or cloud secret managers
const ENCRYPTION_KEY =
  process.env.ENCRYPTION_KEY || randomBytes(32).toString("hex");

// In-memory storage for user accounts and sensitive data
// WARNING: All data is lost when server restarts (no persistent storage)
const users = [];
const sensitiveData = [];

// SECURITY IMPROVEMENT #2: Using scrypt for password hashing
// scrypt is a memory-hard key derivation function designed for password hashing
// It's resistant to GPU/ASIC attacks because it requires significant memory
// Salt is automatically generated and stored with the hash
// Parameters: N=16384 (CPU/memory cost), r=8 (block size), p=1 (parallelization)
const hashPassword = async (password) => {
  // Generate a random 16-byte salt using CSPRNG
  // Each password gets a unique salt, preventing rainbow table attacks
  const salt = randomBytes(16).toString("hex");

  // Derive a 64-byte key from password and salt
  // scrypt parameters make this computation expensive (intentionally slow)
  const derivedKey = await scryptAsync(password, salt, 64, {
    N: 16384,
    r: 8,
    p: 1,
  });

  // Store salt and hash together in format: salt:hash
  // Both salt and hash are needed for verification
  return `${salt}:${derivedKey.toString("hex")}`;
};

// Verify a password against a stored hash
// Uses constant-time comparison to prevent timing attacks
const verifyPassword = async (password, storedHash) => {
  // Split stored hash into salt and hash components
  const [salt, hash] = storedHash.split(":");

  // Re-hash the provided password with the same salt
  const derivedKey = await scryptAsync(password, salt, 64, {
    N: 16384,
    r: 8,
    p: 1,
  });

  // Compare hashes using constant-time comparison
  // timingSafeEqual prevents timing attacks by always taking the same time
  // regardless of where the comparison fails
  const hashBuffer = Buffer.from(hash, "hex");
  const derivedKeyBuffer = Buffer.from(derivedKey);

  // Buffers must be same length for timingSafeEqual
  if (hashBuffer.length !== derivedKeyBuffer.length) {
    return false;
  }

  return timingSafeEqual(hashBuffer, derivedKeyBuffer);
};

// SECURITY IMPROVEMENT #3: Using AES-256-GCM for authenticated encryption
// GCM (Galois/Counter Mode) provides both encryption and authentication
// This prevents tampering with encrypted data
// Each encryption uses a unique IV (initialization vector) for security
const encryptData = (data) => {
  // Generate a unique 12-byte IV for this encryption operation
  // Never reuse IVs with the same key - this is critical for security
  const iv = randomBytes(12);

  // Parse encryption key from hex string to Buffer
  const key = Buffer.from(ENCRYPTION_KEY, "hex");

  // Create cipher using AES-256-GCM (authenticated encryption)
  const cipher = createCipheriv("aes-256-gcm", key, iv);

  // Encrypt the data
  let encrypted = cipher.update(data, "utf8", "hex");
  encrypted += cipher.final("hex");

  // Get authentication tag - this proves data hasn't been tampered with
  const authTag = cipher.getAuthTag().toString("hex");

  // Return IV, encrypted data, and auth tag - all are needed for decryption
  // Format: iv:authTag:encrypted
  return `${iv.toString("hex")}:${authTag}:${encrypted}`;
};

// Decrypt data encrypted with AES-256-GCM
// Verifies authentication tag to detect any tampering
const decryptData = (encryptedData) => {
  try {
    // Split the stored data into its components
    const [ivHex, authTagHex, encrypted] = encryptedData.split(":");

    const iv = Buffer.from(ivHex, "hex");
    const authTag = Buffer.from(authTagHex, "hex");
    const key = Buffer.from(ENCRYPTION_KEY, "hex");

    // Create decipher with the same algorithm and key
    const decipher = createDecipheriv("aes-256-gcm", key, iv);

    // Set authentication tag - GCM will verify this during decryption
    // If data was tampered with, decryption will fail
    decipher.setAuthTag(authTag);

    // Decrypt the data
    let decrypted = decipher.update(encrypted, "hex", "utf8");
    decrypted += decipher.final("utf8");

    return decrypted;
  } catch (error) {
    // If decryption fails (wrong key, tampered data), return error indicator
    return "[DECRYPTION FAILED - DATA MAY BE CORRUPTED]";
  }
};

// Main HTML page generator
const htmlPage = (content, error = undefined) => `
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Secure Crypto - Week 2 Demo</title>
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body {
            font-family: system-ui, -apple-system, sans-serif;
            background: linear-gradient(135deg, #11998e 0%, #38ef7d 100%);
            min-height: 100vh;
            padding: 2rem;
        }
        .container {
            max-width: 900px;
            margin: 0 auto;
            background: white;
            border-radius: 12px;
            box-shadow: 0 20px 60px rgba(0,0,0,0.3);
            padding: 2rem;
        }
        .success {
            background: #38ef7d;
            color: white;
            padding: 1rem;
            border-radius: 8px;
            margin-bottom: 2rem;
            font-weight: bold;
        }
        .info {
            background: #4dabf7;
            color: white;
            padding: 1rem;
            border-radius: 8px;
            margin-bottom: 2rem;
        }
        .error {
            background: #ff6b6b;
            color: white;
            padding: 1rem;
            border-radius: 8px;
            margin-bottom: 1rem;
        }
        h1 {
            color: #11998e;
            margin-bottom: 0.5rem;
        }
        h2 {
            color: #333;
            margin: 2rem 0 1rem 0;
            padding-bottom: 0.5rem;
            border-bottom: 2px solid #11998e;
        }
        .subtitle {
            color: #666;
            margin-bottom: 2rem;
        }
        form {
            display: flex;
            flex-direction: column;
            gap: 1rem;
            margin-bottom: 2rem;
            padding: 1.5rem;
            background: #f8f9fa;
            border-radius: 8px;
        }
        label {
            font-weight: 600;
            color: #333;
        }
        input {
            padding: 0.75rem;
            border: 2px solid #e0e0e0;
            border-radius: 6px;
            font-family: inherit;
            font-size: 1rem;
        }
        input:focus {
            outline: none;
            border-color: #11998e;
        }
        button {
            background: #11998e;
            color: white;
            border: none;
            padding: 0.75rem 1.5rem;
            border-radius: 6px;
            font-size: 1rem;
            font-weight: 600;
            cursor: pointer;
            transition: background 0.2s;
        }
        button:hover {
            background: #0d7a6f;
        }
        .data-list {
            background: #f8f9fa;
            padding: 1rem;
            border-radius: 8px;
        }
        .data-item {
            background: white;
            padding: 1rem;
            margin-bottom: 0.5rem;
            border-radius: 6px;
            border-left: 4px solid #11998e;
        }
        .data-item strong {
            color: #11998e;
        }
        .security-feature {
            background: #d3f9d8;
            border-left: 4px solid #38ef7d;
            padding: 1rem;
            margin: 1rem 0;
            border-radius: 4px;
        }
        .security-feature h3 {
            color: #11998e;
            margin-bottom: 0.5rem;
        }
        code {
            background: #f1f3f5;
            padding: 0.2rem 0.4rem;
            border-radius: 3px;
            font-family: monospace;
            font-size: 0.9em;
        }
    </style>
</head>
<body>
    <div class="container">
        <div class="success">
            ✅ SECURE VERSION - Best Practices Implemented
        </div>
        
        <h1>Cryptographic Failures Demo</h1>
        <p class="subtitle">Demonstrating secure cryptographic practices</p>

        ${error ? `<div class="error">${error}</div>` : ""}

        <h2>Register / Login User</h2>
        <form method="POST" action="/register">
            <label for="username">Username:</label>
            <input type="text" id="username" name="username" required>
            
            <label for="password">Password:</label>
            <input type="password" id="password" name="password" required>
            
            <button type="submit">Register / Login</button>
        </form>

        <h2>Store Sensitive Data (Credit Card)</h2>
        <form method="POST" action="/store-data">
            <label for="cardname">Cardholder Name:</label>
            <input type="text" id="cardname" name="name" required>
            
            <label for="cardnumber">Credit Card Number:</label>
            <input type="text" id="cardnumber" name="cardnumber" placeholder="1234-5678-9012-3456" required>
            
            <button type="submit">Store Data</button>
        </form>

        ${content}

        <h2>Security Features Implemented</h2>
        
        <div class="security-feature">
            <h3>1. Strong Password Hashing (scrypt)</h3>
            <p><strong>Implementation:</strong> Using scrypt with N=16384, r=8, p=1 parameters.</p>
            <p><strong>Security:</strong> Memory-hard function resistant to GPU/ASIC attacks. Each hash takes ~100ms, making brute-force attacks impractical.</p>
            <p><strong>Salt:</strong> Automatic random 16-byte salt per password prevents rainbow table attacks.</p>
        </div>

        <div class="security-feature">
            <h3>2. Environment-Based Key Management</h3>
            <p><strong>Implementation:</strong> Encryption keys loaded from environment variables.</p>
            <p><strong>Security:</strong> Keys never stored in source code. In production, use AWS KMS, Azure Key Vault, or HashiCorp Vault.</p>
            <p><strong>Current Key:</strong> ${ENCRYPTION_KEY.substring(0, 16)}... (truncated for display)</p>
        </div>

        <div class="security-feature">
            <h3>3. Authenticated Encryption (AES-256-GCM)</h3>
            <p><strong>Implementation:</strong> AES-256 in GCM mode with unique IVs per encryption.</p>
            <p><strong>Security:</strong> Provides both confidentiality and authenticity. Any tampering is detected.</p>
            <p><strong>IV Generation:</strong> Cryptographically secure random IV for each operation.</p>
        </div>

        <div class="security-feature">
            <h3>4. Timing Attack Prevention</h3>
            <p><strong>Implementation:</strong> Using <code>timingSafeEqual()</code> for password verification.</p>
            <p><strong>Security:</strong> Constant-time comparison prevents timing side-channel attacks.</p>
        </div>

        <div class="info">
            <strong>Try this:</strong> Register two users with the same password. Notice each hash is different due to unique salts!
            Try storing the same credit card number twice - different ciphertexts due to unique IVs.
        </div>
    </div>
</body>
</html>
`;

// Handle incoming HTTP requests
const requestHandler = async (req, res) => {
  const parsedUrl = parse(req.url, true);
  const pathname = parsedUrl.pathname;
  const method = req.method;

  // Set basic headers
  res.setHeader("Content-Type", "text/html");

  // Route: Homepage
  if (pathname === "/" && method === "GET") {
    let content = "<h2>Registered Users</h2><div class='data-list'>";
    if (users.length === 0) {
      content += "<p>No users registered yet.</p>";
    } else {
      users.forEach((user) => {
        // Show only a truncated hash - never expose full hashes to clients
        const truncatedHash = user.passwordHash.substring(0, 40) + "...";
        content += `
          <div class="data-item">
            <strong>Username:</strong> ${user.username}<br>
            <strong>Password Hash (scrypt):</strong> <code>${truncatedHash}</code><br>
            <small>Note: Different hash for same password due to unique salt</small>
          </div>
        `;
      });
    }
    content += "</div>";

    content += "<h2>Stored Sensitive Data</h2><div class='data-list'>";
    if (sensitiveData.length === 0) {
      content += "<p>No sensitive data stored yet.</p>";
    } else {
      sensitiveData.forEach((data) => {
        const decrypted = decryptData(data.encryptedCard);
        // Truncate encrypted data for display
        const truncatedEncrypted =
          data.encryptedCard.length > 80
            ? data.encryptedCard.substring(0, 80) + "..."
            : data.encryptedCard;
        content += `
          <div class="data-item">
            <strong>Name:</strong> ${data.name}<br>
            <strong>Card (Encrypted):</strong> <code>${truncatedEncrypted}</code><br>
            <strong>Card (Decrypted):</strong> ${decrypted}<br>
            <small>Note: Each encryption produces different ciphertext due to unique IV</small>
          </div>
        `;
      });
    }
    content += "</div>";

    res.writeHead(200);
    res.end(htmlPage(content));
    return;
  }

  // Route: Register/Login User
  if (pathname === "/register" && method === "POST") {
    let body = "";
    req.on("data", (chunk) => {
      body += chunk.toString();
    });

    req.on("end", async () => {
      const params = new URLSearchParams(body);
      const username = params.get("username");
      const password = params.get("password");

      if (!username || !password) {
        res.writeHead(200);
        res.end(htmlPage("", "Username and password are required"));
        return;
      }

      // Check if user exists
      const existingUser = users.find((u) => u.username === username);
      if (existingUser) {
        // Verify password using secure comparison
        const isValid = await verifyPassword(
          password,
          existingUser.passwordHash,
        );
        if (isValid) {
          res.writeHead(302, { Location: "/" });
          res.end();
        } else {
          res.writeHead(200);
          res.end(htmlPage("", "Invalid password"));
        }
      } else {
        // Register new user with secure password hashing
        const passwordHash = await hashPassword(password);
        users.push({ username, passwordHash });
        res.writeHead(302, { Location: "/" });
        res.end();
      }
    });
    return;
  }

  // Route: Store Sensitive Data
  if (pathname === "/store-data" && method === "POST") {
    let body = "";
    req.on("data", (chunk) => {
      body += chunk.toString();
    });

    req.on("end", () => {
      const params = new URLSearchParams(body);
      const name = params.get("name");
      const cardnumber = params.get("cardnumber");

      if (!name || !cardnumber) {
        res.writeHead(200);
        res.end(htmlPage("", "Name and card number are required"));
        return;
      }

      // Encrypt sensitive data with unique IV and authenticated encryption
      const encryptedCard = encryptData(cardnumber);

      sensitiveData.push({ name, encryptedCard });
      res.writeHead(302, { Location: "/" });
      res.end();
    });
    return;
  }

  // 404 for all other routes
  res.writeHead(404);
  res.end(htmlPage("<p>Page not found</p>"));
};

// Create and start the server
const server = createServer(requestHandler);

server.listen(PORT, () => {
  console.log(`✅ SECURE Server running at http://localhost:${PORT}`);
  console.log(`🔒 Using secure cryptographic practices`);
  console.log(`📚 Educational demonstration of proper security implementation`);
  if (!process.env.ENCRYPTION_KEY) {
    console.log(
      `⚠️  Using generated encryption key (set ENCRYPTION_KEY env var for production)`,
    );
  }
});
