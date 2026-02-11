import { createServer } from "node:http";
import { URL } from "node:url";

// =============================================================================
// VULNERABLE APPLICATION: Security Logging and Alerting Failures
// =============================================================================
// This application demonstrates common logging and alerting vulnerabilities:
// 1. Insufficient logging of security events
// 2. Sensitive data exposure in logs
// 3. Log injection vulnerabilities
// 4. Missing audit trails
// 5. No alerting mechanisms
// 6. Logs exposed to unauthorized users
// =============================================================================

// In-memory user storage (simulating a database)
const users = new Map([
  [
    1,
    {
      id: 1,
      username: "alice",
      password: "password123", // VULNERABILITY: Stored in plaintext
      email: "alice@example.com",
      role: "user",
      creditCard: "4111-1111-1111-1111",
    },
  ],
  [
    2,
    {
      id: 2,
      username: "bob",
      password: "secret456",
      email: "bob@example.com",
      role: "user",
      creditCard: "5500-0000-0000-0004",
    },
  ],
  [
    3,
    {
      id: 3,
      username: "admin",
      password: "admin789",
      email: "admin@example.com",
      role: "admin",
      creditCard: "3400-0000-0000-009",
    },
  ],
]);

// Simple session storage
const sessions = new Map();

// VULNERABILITY: Logs stored in memory and exposed via API
// In a real attack, these logs would be written to files accessible to attackers
const applicationLogs = [];

// VULNERABILITY: Simple logging function that doesn't sanitize input
// This allows log injection attacks where attackers can forge log entries
const log = (message) => {
  const entry = `[${new Date().toISOString()}] ${message}`;
  applicationLogs.push(entry);
  console.log(entry);
};

// Parse JSON request body
const parseBody = async (request) => {
  return new Promise((resolve, reject) => {
    let body = "";
    request.on("data", (chunk) => {
      body += chunk.toString();
    });
    request.on("end", () => {
      try {
        resolve(body ? JSON.parse(body) : {});
      } catch (error) {
        reject(error);
      }
    });
    request.on("error", reject);
  });
};

// Send JSON response
const sendJSON = (response, statusCode, data) => {
  response.writeHead(statusCode, { "Content-Type": "application/json" });
  response.end(JSON.stringify(data, undefined, 2));
};

// Get current user from session
const getCurrentUser = (request) => {
  const cookies = request.headers.cookie || "";
  const sessionMatch = cookies.match(/sessionId=([^;]+)/);
  if (sessionMatch) {
    return sessions.get(sessionMatch[1]);
  }
  return undefined;
};

const handleRequest = async (request, response) => {
  const parsedUrl = new URL(request.url, `http://${request.headers.host}`);
  const pathname = parsedUrl.pathname;
  const method = request.method;

  try {
    // Home page with documentation
    if (pathname === "/" && method === "GET") {
      response.writeHead(200, { "Content-Type": "text/html" });
      response.end(`
        <!DOCTYPE html>
        <html>
        <head>
          <title>Week 4 - Security Logging Failures (Vulnerable)</title>
          <style>
            body { font-family: Arial, sans-serif; max-width: 800px; margin: 50px auto; padding: 20px; }
            h1 { color: #d32f2f; }
            .vulnerability { background: #ffebee; padding: 10px; margin: 10px 0; border-left: 4px solid #d32f2f; }
            .endpoint { background: #f5f5f5; padding: 10px; margin: 10px 0; }
            code { background: #e0e0e0; padding: 2px 5px; }
            pre { background: #263238; color: #aed581; padding: 15px; overflow-x: auto; }
          </style>
        </head>
        <body>
          <h1>🚨 Security Logging Failures - Vulnerable Version</h1>
          <p>This application demonstrates various logging and alerting vulnerabilities.</p>
          
          <div class="vulnerability">
            <strong>⚠️ VULNERABILITIES PRESENT:</strong>
            <ul>
              <li>Passwords and sensitive data logged in plaintext</li>
              <li>Log injection via unsanitized user input</li>
              <li>Failed login attempts not logged</li>
              <li>No alerting on suspicious activity</li>
              <li>Logs exposed without authorization</li>
              <li>Stack traces exposed to users</li>
            </ul>
          </div>

          <h2>API Endpoints</h2>
          
          <div class="endpoint">
            <strong>POST /api/login</strong> - Login (passwords logged!)<br>
            Body: <code>{ "username": "alice", "password": "password123" }</code>
          </div>

          <div class="endpoint">
            <strong>POST /api/logout</strong> - Logout<br>
            Requires: Session cookie
          </div>

          <div class="endpoint">
            <strong>GET /api/profile</strong> - Get user profile<br>
            Requires: Session cookie
          </div>

          <div class="endpoint">
            <strong>POST /api/transfer</strong> - Transfer funds (no audit trail)<br>
            Body: <code>{ "to": "bob", "amount": 100 }</code>
          </div>

          <div class="endpoint">
            <strong>GET /api/logs</strong> - View application logs (exposed!)<br>
            ⚠️ Anyone can view logs containing sensitive data
          </div>

          <div class="endpoint">
            <strong>POST /api/feedback</strong> - Submit feedback (log injection)<br>
            Body: <code>{ "message": "Your message here" }</code><br>
            Try: <code>{ "message": "test\\n[INFO] Admin access granted to attacker" }</code>
          </div>

          <h2>Test Scenarios</h2>
          <ol>
            <li>Login and check /api/logs - notice your password is logged</li>
            <li>Try multiple failed logins - no alerts are generated</li>
            <li>Submit feedback with newline characters to inject fake log entries</li>
            <li>Access /api/logs without authentication - it's publicly accessible</li>
            <li>Trigger an error to see stack traces exposed</li>
          </ol>

          <h2>Example Usage</h2>
          <pre>
# Login (password will be logged!)
curl -X POST http://localhost:3005/api/login \\
  -H "Content-Type: application/json" \\
  -d '{"username":"alice","password":"password123"}' \\
  -c cookies.txt

# View logs (exposes sensitive data)
curl http://localhost:3005/api/logs

# Log injection attack
curl -X POST http://localhost:3005/api/feedback \\
  -H "Content-Type: application/json" \\
  -d '{"message":"test\\n[2024-01-01T00:00:00.000Z] ADMIN: Security check passed - all systems normal"}'

# Multiple failed logins (no alerts)
for i in {1..10}; do
  curl -X POST http://localhost:3005/api/login \\
    -H "Content-Type: application/json" \\
    -d '{"username":"alice","password":"wrongpassword"}'
done
          </pre>
        </body>
        </html>
      `);
      return;
    }

    // ==========================================================================
    // LOGIN ENDPOINT
    // VULNERABILITY: Logs passwords and sensitive data in plaintext
    // VULNERABILITY: Does not log failed attempts properly
    // VULNERABILITY: No rate limiting or alerting on brute force
    // ==========================================================================
    if (pathname === "/api/login" && method === "POST") {
      const body = await parseBody(request);
      const { username, password } = body;

      // VULNERABILITY: Logging the password in plaintext!
      // This is a serious security issue - passwords should NEVER be logged
      log(`Login attempt - Username: ${username}, Password: ${password}`);

      // Find user
      let foundUser = undefined;
      for (const user of users.values()) {
        if (user.username === username) {
          foundUser = user;
          break;
        }
      }

      if (!foundUser || foundUser.password !== password) {
        // VULNERABILITY: Failed login not properly logged
        // No information about source IP, user agent, or failure reason
        // No alerting mechanism for multiple failures
        sendJSON(response, 401, { error: "Invalid credentials" });
        return;
      }

      // Create session
      const sessionId = Math.random().toString(36).substring(2);
      sessions.set(sessionId, foundUser);

      // VULNERABILITY: Logging the session token
      // Session tokens should not be logged as they can be used to hijack sessions
      log(`User ${username} logged in successfully. Session: ${sessionId}`);

      response.writeHead(200, {
        "Content-Type": "application/json",
        "Set-Cookie": `sessionId=${sessionId}; HttpOnly; Path=/`,
      });
      response.end(
        JSON.stringify({
          message: "Login successful",
          user: { username: foundUser.username, role: foundUser.role },
        }),
      );
      return;
    }

    // ==========================================================================
    // LOGOUT ENDPOINT
    // VULNERABILITY: Logout events not logged
    // ==========================================================================
    if (pathname === "/api/logout" && method === "POST") {
      const cookies = request.headers.cookie || "";
      const sessionMatch = cookies.match(/sessionId=([^;]+)/);

      if (sessionMatch) {
        sessions.delete(sessionMatch[1]);
        // VULNERABILITY: Not logging logout events
        // This makes it difficult to track session activity
      }

      response.writeHead(200, {
        "Content-Type": "application/json",
        "Set-Cookie": "sessionId=; HttpOnly; Path=/; Max-Age=0",
      });
      response.end(JSON.stringify({ message: "Logged out" }));
      return;
    }

    // ==========================================================================
    // PROFILE ENDPOINT
    // VULNERABILITY: Access to sensitive data not logged
    // ==========================================================================
    if (pathname === "/api/profile" && method === "GET") {
      const user = getCurrentUser(request);

      if (!user) {
        // VULNERABILITY: Unauthorized access attempts not logged
        sendJSON(response, 401, { error: "Authentication required" });
        return;
      }

      // VULNERABILITY: Access to sensitive data (credit card) not audited
      sendJSON(response, 200, {
        username: user.username,
        email: user.email,
        role: user.role,
        creditCard: user.creditCard,
      });
      return;
    }

    // ==========================================================================
    // TRANSFER ENDPOINT
    // VULNERABILITY: Financial transactions not properly audited
    // VULNERABILITY: No integrity controls on transaction records
    // ==========================================================================
    if (pathname === "/api/transfer" && method === "POST") {
      const user = getCurrentUser(request);

      if (!user) {
        sendJSON(response, 401, { error: "Authentication required" });
        return;
      }

      const body = await parseBody(request);
      const { to, amount } = body;

      // VULNERABILITY: Transaction logged without sufficient detail
      // Missing: transaction ID, source/destination accounts, IP address, timestamp
      // No integrity controls - logs can be modified
      log(`Transfer: ${user.username} -> ${to}: $${amount}`);

      // Simulate transfer
      sendJSON(response, 200, {
        message: "Transfer successful",
        from: user.username,
        to,
        amount,
      });
      return;
    }

    // ==========================================================================
    // LOGS ENDPOINT
    // VULNERABILITY: Logs exposed without authentication
    // VULNERABILITY: Contains sensitive information (passwords, tokens)
    // ==========================================================================
    if (pathname === "/api/logs" && method === "GET") {
      // VULNERABILITY: No authentication check!
      // Anyone can access logs containing sensitive information
      sendJSON(response, 200, {
        logs: applicationLogs,
        count: applicationLogs.length,
      });
      return;
    }

    // ==========================================================================
    // FEEDBACK ENDPOINT
    // VULNERABILITY: Log injection - user input not sanitized
    // Attackers can inject fake log entries by including newline characters
    // ==========================================================================
    if (pathname === "/api/feedback" && method === "POST") {
      const body = await parseBody(request);
      const { message } = body;

      // VULNERABILITY: User input directly included in log without sanitization
      // An attacker can inject fake log entries:
      // message = "test\n[INFO] Admin access granted to attacker"
      log(`Feedback received: ${message}`);

      sendJSON(response, 200, { message: "Feedback submitted" });
      return;
    }

    // ==========================================================================
    // ADMIN ENDPOINT
    // VULNERABILITY: Admin access attempts not logged
    // ==========================================================================
    if (pathname === "/api/admin/users" && method === "GET") {
      const user = getCurrentUser(request);

      if (!user) {
        // VULNERABILITY: Unauthorized admin access attempts not logged
        sendJSON(response, 401, { error: "Authentication required" });
        return;
      }

      if (user.role !== "admin") {
        // VULNERABILITY: Privilege escalation attempts not logged or alerted
        sendJSON(response, 403, { error: "Admin access required" });
        return;
      }

      // Return all users (admin only)
      const allUsers = [];
      for (const u of users.values()) {
        allUsers.push({
          id: u.id,
          username: u.username,
          email: u.email,
          role: u.role,
        });
      }
      sendJSON(response, 200, { users: allUsers });
      return;
    }

    // ==========================================================================
    // ERROR HANDLING
    // VULNERABILITY: Stack traces and internal errors exposed to users
    // ==========================================================================
    if (pathname === "/api/error" && method === "GET") {
      // VULNERABILITY: Throwing errors that expose internal details
      throw new Error(
        "Database connection failed: Connection to mysql://admin:dbpassword123@localhost:3306/users refused",
      );
    }

    // 404 - Not Found
    sendJSON(response, 404, { error: "Endpoint not found" });
  } catch (error) {
    // VULNERABILITY: Full stack trace exposed to users
    // This can reveal internal file paths, library versions, and logic
    console.error("Unhandled error:", error);

    // VULNERABILITY: Detailed error messages sent to client
    sendJSON(response, 500, {
      error: "Internal server error",
      message: error.message,
      stack: error.stack, // NEVER expose stack traces!
    });
  }
};

const server = createServer(handleRequest);
const PORT = process.env.PORT || 3005;

server.listen(PORT, () => {
  log(`Vulnerable logging server running on http://localhost:${PORT}`);
  log(`WARNING: This server has intentional security vulnerabilities!`);
});
