import { createServer } from "node:http";
import { randomBytes, createHash } from "node:crypto";
import { promisify } from "node:util";
import { URL } from "node:url";

const randomBytesAsync = promisify(randomBytes);

// =============================================================================
// SECURE APPLICATION: Proper Security Logging and Alerting
// =============================================================================
// This application demonstrates secure logging practices:
// 1. Comprehensive logging of security events
// 2. Protection of sensitive data in logs
// 3. Log injection prevention through sanitization
// 4. Structured logging for easy parsing
// 5. Alerting on suspicious activities
// 6. Audit trails with integrity controls
// =============================================================================

// In-memory user storage (simulating a database)
const users = new Map([
  [
    1,
    {
      id: 1,
      username: "alice",
      // In production, passwords should be hashed with bcrypt or argon2
      passwordHash: createHash("sha256").update("password123").digest("hex"),
      email: "alice@example.com",
      role: "user",
      // Sensitive data that should NEVER be logged
      creditCard: "4111-1111-1111-1111",
    },
  ],
  [
    2,
    {
      id: 2,
      username: "bob",
      passwordHash: createHash("sha256").update("secret456").digest("hex"),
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
      passwordHash: createHash("sha256").update("admin789").digest("hex"),
      email: "admin@example.com",
      role: "admin",
      creditCard: "3400-0000-0000-009",
    },
  ],
]);

// Secure session storage with expiration
const sessions = new Map();
const SESSION_DURATION = 30 * 60 * 1000; // 30 minutes

// Failed login attempt tracking for alerting
// In production, use Redis or a database for distributed systems
const failedLoginAttempts = new Map();
const FAILED_LOGIN_THRESHOLD = 5;
const FAILED_LOGIN_WINDOW = 15 * 60 * 1000; // 15 minutes

// Alerts storage (in production, send to SIEM, email, Slack, etc.)
const securityAlerts = [];

// Audit log with integrity (in production, use append-only database or WORM storage)
const auditLog = [];

// =============================================================================
// SECURE LOGGING SYSTEM
// =============================================================================

// Log levels for different severity
const LogLevel = {
  DEBUG: "DEBUG",
  INFO: "INFO",
  WARN: "WARN",
  ERROR: "ERROR",
  SECURITY: "SECURITY",
  ALERT: "ALERT",
};

// Sanitize user input to prevent log injection attacks
// Removes or encodes characters that could forge log entries
const sanitizeForLog = (input) => {
  if (typeof input !== "string") {
    return String(input);
  }
  // Remove newlines, carriage returns, and other control characters
  // that could be used to inject fake log entries
  return input
    .replace(/[\r\n]/g, " ")
    .replace(/[\x00-\x1F\x7F]/g, "")
    .substring(0, 1000); // Limit length to prevent log flooding
};

// Generate a unique log entry ID for integrity tracking
const generateLogId = () => {
  return randomBytes(8).toString("hex");
};

// Calculate hash for log entry integrity
const calculateLogHash = (entry) => {
  return createHash("sha256").update(JSON.stringify(entry)).digest("hex");
};

// Structured secure logging function
// Uses JSON format for easy parsing by log management systems
const secureLog = (level, event, details = {}) => {
  const logId = generateLogId();
  const timestamp = new Date().toISOString();

  // Create structured log entry
  const logEntry = {
    id: logId,
    timestamp,
    level,
    event,
    // Sanitize all string values in details
    details: Object.fromEntries(
      Object.entries(details).map(([key, value]) => [
        key,
        typeof value === "string" ? sanitizeForLog(value) : value,
      ]),
    ),
  };

  // Add integrity hash
  logEntry.hash = calculateLogHash({
    id: logEntry.id,
    timestamp: logEntry.timestamp,
    level: logEntry.level,
    event: logEntry.event,
    details: logEntry.details,
  });

  // Output as JSON for log aggregation systems
  console.log(JSON.stringify(logEntry));

  // Store in audit log for this demo
  auditLog.push(logEntry);

  return logEntry;
};

// Security-specific logging for audit trails
const logSecurityEvent = (event, request, details = {}) => {
  return secureLog(LogLevel.SECURITY, event, {
    ...details,
    ip: request.socket.remoteAddress,
    userAgent: sanitizeForLog(request.headers["user-agent"] || "unknown"),
    method: request.method,
    path: request.url,
  });
};

// =============================================================================
// ALERTING SYSTEM
// =============================================================================

// Check and alert on suspicious activities
const checkAndAlert = (alertType, details) => {
  const alert = {
    id: generateLogId(),
    timestamp: new Date().toISOString(),
    type: alertType,
    details,
    acknowledged: false,
  };

  securityAlerts.push(alert);

  // Log the alert
  secureLog(LogLevel.ALERT, alertType, details);

  // In production, this would:
  // - Send email to security team
  // - Post to Slack/Teams
  // - Create ticket in incident management system
  // - Send to SIEM
  console.log(`\n🚨 SECURITY ALERT: ${alertType}`);
  console.log(JSON.stringify(details, undefined, 2));
  console.log("");

  return alert;
};

// Track failed login attempts and alert on brute force
const trackFailedLogin = (username, request) => {
  const key = `${username}:${request.socket.remoteAddress}`;
  const now = Date.now();

  // Get or initialize tracking data
  let tracking = failedLoginAttempts.get(key);
  if (!tracking) {
    tracking = { attempts: [], alerted: false };
    failedLoginAttempts.set(key, tracking);
  }

  // Add this attempt
  tracking.attempts.push(now);

  // Remove attempts outside the window
  tracking.attempts = tracking.attempts.filter(
    (time) => now - time < FAILED_LOGIN_WINDOW,
  );

  // Check if threshold exceeded
  if (tracking.attempts.length >= FAILED_LOGIN_THRESHOLD && !tracking.alerted) {
    tracking.alerted = true;
    checkAndAlert("BRUTE_FORCE_DETECTED", {
      username: sanitizeForLog(username),
      ip: request.socket.remoteAddress,
      attempts: tracking.attempts.length,
      window: `${FAILED_LOGIN_WINDOW / 1000 / 60} minutes`,
      message: `Multiple failed login attempts detected for user "${sanitizeForLog(username)}" from IP ${request.socket.remoteAddress}`,
    });
    return true;
  }

  return false;
};

// Reset failed login tracking on successful login
const resetFailedLogins = (username, request) => {
  const key = `${username}:${request.socket.remoteAddress}`;
  failedLoginAttempts.delete(key);
};

// =============================================================================
// HELPER FUNCTIONS
// =============================================================================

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

// Get current user from session with validation
const getCurrentUser = (request) => {
  const cookies = request.headers.cookie || "";
  const sessionMatch = cookies.match(/sessionId=([^;]+)/);

  if (!sessionMatch) {
    return undefined;
  }

  const sessionData = sessions.get(sessionMatch[1]);

  if (!sessionData) {
    return undefined;
  }

  // Check session expiration
  if (Date.now() > sessionData.expiresAt) {
    sessions.delete(sessionMatch[1]);
    return undefined;
  }

  return sessionData.user;
};

// Mask sensitive data for logging
// Shows only last 4 characters of sensitive values
const maskSensitive = (value) => {
  if (!value || value.length < 8) {
    return "****";
  }
  return "*".repeat(value.length - 4) + value.slice(-4);
};

// =============================================================================
// REQUEST HANDLER
// =============================================================================

const handleRequest = async (request, response) => {
  const parsedUrl = new URL(request.url, `http://${request.headers.host}`);
  const pathname = parsedUrl.pathname;
  const method = request.method;

  // Generate request ID for tracing
  const requestId = generateLogId();

  // Log all incoming requests (without sensitive data)
  secureLog(LogLevel.INFO, "REQUEST_RECEIVED", {
    requestId,
    method,
    path: pathname,
    ip: request.socket.remoteAddress,
    userAgent: sanitizeForLog(request.headers["user-agent"] || "unknown"),
  });

  try {
    // Home page with documentation
    if (pathname === "/" && method === "GET") {
      response.writeHead(200, { "Content-Type": "text/html" });
      response.end(`
        <!DOCTYPE html>
        <html>
        <head>
          <title>Week 4 - Security Logging (Secure)</title>
          <style>
            body { font-family: Arial, sans-serif; max-width: 800px; margin: 50px auto; padding: 20px; }
            h1 { color: #2e7d32; }
            .security { background: #e8f5e9; padding: 10px; margin: 10px 0; border-left: 4px solid #2e7d32; }
            .endpoint { background: #f5f5f5; padding: 10px; margin: 10px 0; }
            code { background: #e0e0e0; padding: 2px 5px; }
            pre { background: #263238; color: #aed581; padding: 15px; overflow-x: auto; }
          </style>
        </head>
        <body>
          <h1>✅ Security Logging - Secure Version</h1>
          <p>This application demonstrates proper security logging and alerting.</p>
          
          <div class="security">
            <strong>✅ SECURITY FEATURES:</strong>
            <ul>
              <li>Structured JSON logging for easy parsing</li>
              <li>Sensitive data never logged (passwords, tokens, credit cards)</li>
              <li>Log injection prevention through input sanitization</li>
              <li>Comprehensive security event logging</li>
              <li>Brute force detection and alerting</li>
              <li>Audit trail with integrity hashes</li>
              <li>Proper error handling without information leakage</li>
            </ul>
          </div>

          <h2>API Endpoints</h2>
          
          <div class="endpoint">
            <strong>POST /api/login</strong> - Secure login with logging<br>
            Body: <code>{ "username": "alice", "password": "password123" }</code><br>
            ✅ Failed attempts are logged and monitored
          </div>

          <div class="endpoint">
            <strong>POST /api/logout</strong> - Logout with session logging<br>
            Requires: Session cookie
          </div>

          <div class="endpoint">
            <strong>GET /api/profile</strong> - Get user profile<br>
            Requires: Session cookie<br>
            ✅ Access to sensitive data is audited
          </div>

          <div class="endpoint">
            <strong>POST /api/transfer</strong> - Transfer funds with audit trail<br>
            Body: <code>{ "to": "bob", "amount": 100 }</code><br>
            ✅ Full audit trail with integrity hash
          </div>

          <div class="endpoint">
            <strong>POST /api/feedback</strong> - Submit feedback (sanitized)<br>
            Body: <code>{ "message": "Your message" }</code><br>
            ✅ Log injection attempts are sanitized
          </div>

          <div class="endpoint">
            <strong>GET /api/admin/audit</strong> - View audit log (admin only)<br>
            Requires: Admin session
          </div>

          <div class="endpoint">
            <strong>GET /api/admin/alerts</strong> - View security alerts (admin only)<br>
            Requires: Admin session
          </div>

          <h2>Test Scenarios</h2>
          <ol>
            <li>Try 5+ failed logins - observe brute force alert triggered</li>
            <li>Submit feedback with newline characters - see sanitization in action</li>
            <li>Make a transfer and check the audit log for the transaction record</li>
            <li>Try to access admin endpoints without admin role - access denied is logged</li>
            <li>Check server console for structured JSON logs</li>
          </ol>

          <h2>Example Usage</h2>
          <pre>
# Login (password NOT logged)
curl -X POST http://localhost:3006/api/login \\
  -H "Content-Type: application/json" \\
  -d '{"username":"alice","password":"password123"}' \\
  -c cookies.txt

# Trigger brute force detection (5+ failed attempts)
for i in {1..6}; do
  curl -X POST http://localhost:3006/api/login \\
    -H "Content-Type: application/json" \\
    -d '{"username":"alice","password":"wrongpassword"}'
done

# Try log injection (will be sanitized)
curl -X POST http://localhost:3006/api/feedback \\
  -H "Content-Type: application/json" \\
  -d '{"message":"test\\n[ALERT] Fake security alert"}'

# Make a transfer (creates audit trail)
curl -X POST http://localhost:3006/api/transfer \\
  -H "Content-Type: application/json" \\
  -d '{"to":"bob","amount":100}' \\
  -b cookies.txt

# View audit log (admin only)
# First login as admin
curl -X POST http://localhost:3006/api/login \\
  -H "Content-Type: application/json" \\
  -d '{"username":"admin","password":"admin789"}' \\
  -c admin-cookies.txt

curl http://localhost:3006/api/admin/audit -b admin-cookies.txt
          </pre>
        </body>
        </html>
      `);
      return;
    }

    // ==========================================================================
    // LOGIN ENDPOINT - Secure Implementation
    // - Logs authentication attempts without exposing passwords
    // - Tracks failed attempts and alerts on brute force
    // - Records successful logins with context
    // ==========================================================================
    if (pathname === "/api/login" && method === "POST") {
      const body = await parseBody(request);
      const { username, password } = body;

      // Log login attempt WITHOUT the password
      logSecurityEvent("LOGIN_ATTEMPT", request, {
        username: sanitizeForLog(username),
        // NEVER log the password!
      });

      // Find user
      let foundUser = undefined;
      for (const user of users.values()) {
        if (user.username === username) {
          foundUser = user;
          break;
        }
      }

      // Hash the provided password for comparison
      const passwordHash = createHash("sha256")
        .update(password || "")
        .digest("hex");

      if (!foundUser || foundUser.passwordHash !== passwordHash) {
        // Log failed authentication with details for forensics
        logSecurityEvent("LOGIN_FAILED", request, {
          username: sanitizeForLog(username),
          reason: !foundUser ? "USER_NOT_FOUND" : "INVALID_PASSWORD",
        });

        // Track failed attempt and check for brute force
        trackFailedLogin(username, request);

        sendJSON(response, 401, { error: "Invalid credentials" });
        return;
      }

      // Generate secure session ID
      const sessionIdBuffer = await randomBytesAsync(32);
      const sessionId = sessionIdBuffer.toString("hex");

      // Store session with expiration
      sessions.set(sessionId, {
        user: foundUser,
        expiresAt: Date.now() + SESSION_DURATION,
        createdAt: Date.now(),
      });

      // Reset failed login tracking
      resetFailedLogins(username, request);

      // Log successful login WITHOUT the session ID
      logSecurityEvent("LOGIN_SUCCESS", request, {
        userId: foundUser.id,
        username: foundUser.username,
        role: foundUser.role,
        // NEVER log session tokens!
      });

      response.writeHead(200, {
        "Content-Type": "application/json",
        "Set-Cookie": `sessionId=${sessionId}; HttpOnly; Path=/; SameSite=Strict`,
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
    // LOGOUT ENDPOINT - Secure Implementation
    // - Logs logout events for session tracking
    // ==========================================================================
    if (pathname === "/api/logout" && method === "POST") {
      const user = getCurrentUser(request);
      const cookies = request.headers.cookie || "";
      const sessionMatch = cookies.match(/sessionId=([^;]+)/);

      if (sessionMatch) {
        sessions.delete(sessionMatch[1]);

        // Log logout event
        if (user) {
          logSecurityEvent("LOGOUT", request, {
            userId: user.id,
            username: user.username,
          });
        }
      }

      response.writeHead(200, {
        "Content-Type": "application/json",
        "Set-Cookie":
          "sessionId=; HttpOnly; Path=/; Max-Age=0; SameSite=Strict",
      });
      response.end(JSON.stringify({ message: "Logged out" }));
      return;
    }

    // ==========================================================================
    // PROFILE ENDPOINT - Secure Implementation
    // - Logs access to sensitive data
    // - Masks sensitive information in responses
    // ==========================================================================
    if (pathname === "/api/profile" && method === "GET") {
      const user = getCurrentUser(request);

      if (!user) {
        logSecurityEvent("UNAUTHORIZED_ACCESS", request, {
          resource: "/api/profile",
          reason: "NO_SESSION",
        });
        sendJSON(response, 401, { error: "Authentication required" });
        return;
      }

      // Log access to profile (potential sensitive data access)
      logSecurityEvent("PROFILE_ACCESS", request, {
        userId: user.id,
        username: user.username,
      });

      // Return profile with masked sensitive data
      sendJSON(response, 200, {
        username: user.username,
        email: user.email,
        role: user.role,
        // Mask credit card - never expose full number
        creditCard: maskSensitive(user.creditCard),
      });
      return;
    }

    // ==========================================================================
    // TRANSFER ENDPOINT - Secure Implementation
    // - Creates comprehensive audit trail
    // - Includes integrity hash for tamper detection
    // ==========================================================================
    if (pathname === "/api/transfer" && method === "POST") {
      const user = getCurrentUser(request);

      if (!user) {
        logSecurityEvent("UNAUTHORIZED_ACCESS", request, {
          resource: "/api/transfer",
          reason: "NO_SESSION",
        });
        sendJSON(response, 401, { error: "Authentication required" });
        return;
      }

      const body = await parseBody(request);
      const { to, amount } = body;

      // Generate unique transaction ID
      const transactionId = generateLogId();

      // Create detailed audit log entry for the transaction
      const auditEntry = logSecurityEvent("FINANCIAL_TRANSACTION", request, {
        transactionId,
        type: "TRANSFER",
        from: {
          userId: user.id,
          username: user.username,
        },
        to: sanitizeForLog(to),
        amount: Number(amount),
        currency: "USD",
        status: "COMPLETED",
      });

      sendJSON(response, 200, {
        message: "Transfer successful",
        transactionId,
        from: user.username,
        to: sanitizeForLog(to),
        amount,
        auditRef: auditEntry.id,
      });
      return;
    }

    // ==========================================================================
    // FEEDBACK ENDPOINT - Secure Implementation
    // - Sanitizes user input to prevent log injection
    // ==========================================================================
    if (pathname === "/api/feedback" && method === "POST") {
      const body = await parseBody(request);
      const { message } = body;

      // Sanitize message before logging to prevent log injection
      // The sanitizeForLog function removes newlines and control characters
      const sanitizedMessage = sanitizeForLog(message);

      secureLog(LogLevel.INFO, "FEEDBACK_RECEIVED", {
        message: sanitizedMessage,
        originalLength: message?.length || 0,
        sanitizedLength: sanitizedMessage.length,
      });

      sendJSON(response, 200, {
        message: "Feedback submitted",
        note: "Your feedback has been logged securely",
      });
      return;
    }

    // ==========================================================================
    // ADMIN AUDIT LOG ENDPOINT - Secure Implementation
    // - Requires admin authentication
    // - Logs access to audit logs
    // ==========================================================================
    if (pathname === "/api/admin/audit" && method === "GET") {
      const user = getCurrentUser(request);

      if (!user) {
        logSecurityEvent("UNAUTHORIZED_ACCESS", request, {
          resource: "/api/admin/audit",
          reason: "NO_SESSION",
        });
        sendJSON(response, 401, { error: "Authentication required" });
        return;
      }

      if (user.role !== "admin") {
        // Log privilege escalation attempt
        logSecurityEvent("PRIVILEGE_ESCALATION_ATTEMPT", request, {
          userId: user.id,
          username: user.username,
          currentRole: user.role,
          requiredRole: "admin",
          resource: "/api/admin/audit",
        });

        // Alert on privilege escalation attempts
        checkAndAlert("PRIVILEGE_ESCALATION_ATTEMPT", {
          userId: user.id,
          username: user.username,
          resource: "/api/admin/audit",
          ip: request.socket.remoteAddress,
        });

        sendJSON(response, 403, { error: "Admin access required" });
        return;
      }

      // Log admin access to audit log
      logSecurityEvent("AUDIT_LOG_ACCESS", request, {
        adminId: user.id,
        adminUsername: user.username,
        entriesRetrieved: auditLog.length,
      });

      // Return last 100 audit entries
      sendJSON(response, 200, {
        entries: auditLog.slice(-100),
        total: auditLog.length,
      });
      return;
    }

    // ==========================================================================
    // ADMIN ALERTS ENDPOINT - Secure Implementation
    // - Requires admin authentication
    // - Shows security alerts
    // ==========================================================================
    if (pathname === "/api/admin/alerts" && method === "GET") {
      const user = getCurrentUser(request);

      if (!user) {
        logSecurityEvent("UNAUTHORIZED_ACCESS", request, {
          resource: "/api/admin/alerts",
          reason: "NO_SESSION",
        });
        sendJSON(response, 401, { error: "Authentication required" });
        return;
      }

      if (user.role !== "admin") {
        logSecurityEvent("PRIVILEGE_ESCALATION_ATTEMPT", request, {
          userId: user.id,
          username: user.username,
          currentRole: user.role,
          requiredRole: "admin",
          resource: "/api/admin/alerts",
        });
        sendJSON(response, 403, { error: "Admin access required" });
        return;
      }

      // Log admin access to alerts
      logSecurityEvent("ALERTS_ACCESS", request, {
        adminId: user.id,
        adminUsername: user.username,
        alertsRetrieved: securityAlerts.length,
      });

      sendJSON(response, 200, {
        alerts: securityAlerts,
        total: securityAlerts.length,
        unacknowledged: securityAlerts.filter((a) => !a.acknowledged).length,
      });
      return;
    }

    // ==========================================================================
    // ERROR TEST ENDPOINT - Secure Implementation
    // - Does not expose internal details
    // ==========================================================================
    if (pathname === "/api/error" && method === "GET") {
      // Throw an error to demonstrate secure error handling
      throw new Error("Simulated error for testing");
    }

    // 404 - Not Found
    secureLog(LogLevel.WARN, "NOT_FOUND", {
      path: pathname,
      method,
      ip: request.socket.remoteAddress,
    });
    sendJSON(response, 404, { error: "Endpoint not found" });
  } catch (error) {
    // Log error securely without exposing internals
    secureLog(LogLevel.ERROR, "UNHANDLED_ERROR", {
      requestId,
      errorType: error.name,
      // Log error message internally but don't expose details
      errorMessage: error.message,
      path: pathname,
    });

    // Return generic error to client - never expose stack traces or internal details
    sendJSON(response, 500, {
      error: "An unexpected error occurred",
      // Provide request ID so admins can correlate with logs
      requestId,
      message: "Please contact support if this persists",
    });
  }
};

const server = createServer(handleRequest);
const PORT = process.env.PORT || 3006;

server.listen(PORT, () => {
  secureLog(LogLevel.INFO, "SERVER_STARTED", {
    port: PORT,
    environment: process.env.NODE_ENV || "development",
  });
  console.log(`\n✅ Secure logging server running on http://localhost:${PORT}`);
  console.log("📋 Check the console for structured JSON log output\n");
});
