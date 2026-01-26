// Import Node.js built-in modules for building the HTTP server and handling cryptography
import { createServer } from "node:http";
import { parse } from "node:url";
// createHash: Function to create hash digests (MD5, SHA256, etc.)
// This is INSECURE for password storage but demonstrates the vulnerability
import { createHash, createCipheriv, createDecipheriv } from "node:crypto";

// Server configuration
const PORT = 3000;

// VULNERABILITY #1: Hardcoded encryption key stored directly in source code
// This key would be exposed if source code is leaked or checked into version control
// In a real attack, anyone with access to the code can decrypt all data
const HARDCODED_KEY = "my-super-secret-key-12345678901"; // Must be 32 bytes for AES-256

// VULNERABILITY #2: Hardcoded IV (Initialization Vector)
// IVs should be unique for each encryption operation, not reused
// Reusing IVs with the same key can reveal patterns in encrypted data
const HARDCODED_IV = "1234567890123456"; // Must be 16 bytes for AES

// In-memory storage for user accounts and sensitive data
// WARNING: All data is lost when server restarts (no persistent storage)
const users = [];
const sensitiveData = [];

// VULNERABILITY #3: Using MD5 for password hashing
// MD5 is a fast, broken hash function designed for checksums, not passwords
// Attackers can use rainbow tables or GPU cracking to break MD5 hashes in seconds
// No salt means identical passwords produce identical hashes, enabling rainbow table attacks
const hashPassword = (password) => {
  return createHash("md5").update(password).digest("hex");
};

// VULNERABILITY #4: Using ECB mode encryption
// ECB (Electronic Codebook) mode is deterministic - same plaintext always produces same ciphertext
// This reveals patterns in data and makes it vulnerable to various attacks
// Should use authenticated encryption modes like GCM instead
const encryptData = (data) => {
  // Pad the key to 32 bytes for AES-256 (insecure practice)
  const key = Buffer.from(HARDCODED_KEY.padEnd(32, "0"));
  const iv = Buffer.from(HARDCODED_IV);

  // Create cipher using ECB-like approach (simplified for demo)
  // In practice, ECB mode doesn't use IV, but this demonstrates deterministic encryption
  const cipher = createCipheriv("aes-256-cbc", key, iv);
  let encrypted = cipher.update(data, "utf8", "hex");
  encrypted += cipher.final("hex");
  return encrypted;
};

// Decrypt data using the same hardcoded key and IV
const decryptData = (encrypted) => {
  const key = Buffer.from(HARDCODED_KEY.padEnd(32, "0"));
  const iv = Buffer.from(HARDCODED_IV);

  const decipher = createDecipheriv("aes-256-cbc", key, iv);
  let decrypted = decipher.update(encrypted, "hex", "utf8");
  decrypted += decipher.final("utf8");
  return decrypted;
};

// Main HTML page generator
const htmlPage = (content, error = undefined) => `
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Vulnerable Crypto - Week 2 Demo</title>
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body {
            font-family: system-ui, -apple-system, sans-serif;
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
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
        .warning {
            background: #ff6b6b;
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
            color: #667eea;
            margin-bottom: 0.5rem;
        }
        h2 {
            color: #333;
            margin: 2rem 0 1rem 0;
            padding-bottom: 0.5rem;
            border-bottom: 2px solid #667eea;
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
            border-color: #667eea;
        }
        button {
            background: #667eea;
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
            background: #5568d3;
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
            border-left: 4px solid #667eea;
        }
        .data-item strong {
            color: #667eea;
        }
        .vulnerability {
            background: #ffe0e0;
            border-left: 4px solid #ff6b6b;
            padding: 1rem;
            margin: 1rem 0;
            border-radius: 4px;
        }
        .vulnerability h3 {
            color: #ff6b6b;
            margin-bottom: 0.5rem;
        }
    </style>
</head>
<body>
    <div class="container">
        <div class="warning">
            ⚠️ VULNERABLE VERSION - For Educational Purposes Only
        </div>
        
        <h1>Cryptographic Failures Demo</h1>
        <p class="subtitle">Demonstrating insecure cryptographic practices</p>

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

        <h2>Vulnerabilities Demonstrated</h2>
        
        <div class="vulnerability">
            <h3>1. Weak Password Hashing (MD5, No Salt)</h3>
            <p><strong>Issue:</strong> MD5 is fast and broken. Attackers can crack millions of hashes per second using GPUs or rainbow tables.</p>
            <p><strong>Attack:</strong> Identical passwords produce identical hashes. No salt means all databases using MD5 share the same vulnerability.</p>
        </div>

        <div class="vulnerability">
            <h3>2. Hardcoded Encryption Key</h3>
            <p><strong>Issue:</strong> The encryption key is stored directly in source code.</p>
            <p><strong>Attack:</strong> Anyone with access to the code (GitHub, leaked source) can decrypt all data.</p>
            <p><strong>Key:</strong> <code>${HARDCODED_KEY}</code></p>
        </div>

        <div class="vulnerability">
            <h3>3. Reused Initialization Vector (IV)</h3>
            <p><strong>Issue:</strong> Same IV used for all encryptions with the same key.</p>
            <p><strong>Attack:</strong> Reveals patterns in encrypted data, enables chosen-plaintext attacks.</p>
            <p><strong>IV:</strong> <code>${HARDCODED_IV}</code></p>
        </div>

        <div class="vulnerability">
            <h3>4. No Authenticated Encryption</h3>
            <p><strong>Issue:</strong> Using CBC mode without HMAC allows tampering.</p>
            <p><strong>Attack:</strong> Attackers can modify ciphertext without detection (padding oracle attacks).</p>
        </div>

        <div class="info">
            <strong>Try this:</strong> Register two users with the same password and notice the hash is identical!
            Open the browser console to see MD5 hashes exposed in responses.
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
        content += `
          <div class="data-item">
            <strong>Username:</strong> ${user.username}<br>
            <strong>Password Hash (MD5):</strong> <code>${user.passwordHash}</code>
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
        content += `
          <div class="data-item">
            <strong>Name:</strong> ${data.name}<br>
            <strong>Card (Encrypted):</strong> <code>${data.encryptedCard}</code><br>
            <strong>Card (Decrypted):</strong> ${decrypted}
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

    req.on("end", () => {
      const params = new URLSearchParams(body);
      const username = params.get("username");
      const password = params.get("password");

      if (!username || !password) {
        res.writeHead(200);
        res.end(htmlPage("", "Username and password are required"));
        return;
      }

      // VULNERABILITY: Using MD5 without salt
      const passwordHash = hashPassword(password);

      // Check if user exists
      const existingUser = users.find((u) => u.username === username);
      if (existingUser) {
        if (existingUser.passwordHash === passwordHash) {
          res.writeHead(302, { Location: "/" });
          res.end();
        } else {
          res.writeHead(200);
          res.end(htmlPage("", "Invalid password"));
        }
      } else {
        // Register new user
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

      // VULNERABILITY: Encrypting with hardcoded key and reused IV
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
  console.log(`🚨 VULNERABLE Server running at http://localhost:${PORT}`);
  console.log(`⚠️  This server demonstrates INSECURE cryptographic practices`);
  console.log(`📚 For educational purposes only - DO NOT use in production`);
});
