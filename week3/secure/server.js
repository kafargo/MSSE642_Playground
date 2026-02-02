import { createServer } from "node:http";
import { randomBytes } from "node:crypto";
import { promisify } from "node:util";
import { URL } from "node:url";

const randomBytesAsync = promisify(randomBytes);

// In-memory data storage
// In production, use a real database with proper security
const users = new Map([
  [
    1,
    {
      id: 1,
      username: "alice",
      email: "alice@example.com",
      role: "user",
      ssn: "123-45-6789",
      salary: 50000,
    },
  ],
  [
    2,
    {
      id: 2,
      username: "bob",
      email: "bob@example.com",
      role: "user",
      ssn: "987-65-4321",
      salary: 60000,
    },
  ],
  [
    3,
    {
      id: 3,
      username: "admin",
      email: "admin@example.com",
      role: "admin",
      ssn: "555-55-5555",
      salary: 100000,
    },
  ],
]);

// Secure session storage with expiration
const sessions = new Map();
const SESSION_DURATION = 30 * 60 * 1000; // 30 minutes

let nextUserId = 4;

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

// Sanitize user object - remove sensitive fields before sending to client
const sanitizeUser = (user) => {
  const { ssn, salary, ...publicData } = user;
  return publicData;
};

// Get current authenticated user from session
// Validates session exists and hasn't expired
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

  // Check if session has expired
  if (Date.now() > sessionData.expiresAt) {
    sessions.delete(sessionMatch[1]);
    return undefined;
  }

  return sessionData.user;
};

// Middleware: Require authentication
// Returns the authenticated user or sends 401 response
const requireAuth = (request, response) => {
  const user = getCurrentUser(request);

  if (!user) {
    sendJSON(response, 401, { error: "Authentication required" });
    return undefined;
  }

  return user;
};

// Middleware: Require specific role
// Checks if user has the required role
const requireRole = (user, requiredRole) => {
  return user.role === requiredRole;
};

// Authorization: Check if user can access resource
// Users can only access their own resources unless they're admin
const canAccessUser = (currentUser, targetUserId) => {
  return currentUser.id === targetUserId || currentUser.role === "admin";
};

// Authorization: Check if user can modify resource
// Users can only modify their own resources unless they're admin
const canModifyUser = (currentUser, targetUserId) => {
  return currentUser.id === targetUserId || currentUser.role === "admin";
};

// Log access control events for security monitoring
const logAccessControl = (action, user, resource, granted) => {
  const timestamp = new Date().toISOString();
  const status = granted ? "GRANTED" : "DENIED";
  console.log(
    `[${timestamp}] ${status} - User: ${user?.username || "anonymous"} (${user?.role || "none"}), Action: ${action}, Resource: ${resource}`,
  );
};

const handleRequest = async (request, response) => {
  const parsedUrl = new URL(request.url, `http://${request.headers.host}`);
  const pathname = parsedUrl.pathname;
  const method = request.method;

  try {
    // Home page with API documentation
    if (pathname === "/" && method === "GET") {
      response.writeHead(200, { "Content-Type": "text/html" });
      response.end(`
        <!DOCTYPE html>
        <html>
        <head>
          <title>Week 3 - Broken Access Control (Secure)</title>
          <style>
            body { font-family: Arial, sans-serif; max-width: 800px; margin: 50px auto; padding: 20px; }
            h1 { color: #2e7d32; }
            .security { background: #e8f5e9; padding: 10px; margin: 10px 0; border-left: 4px solid #2e7d32; }
            .endpoint { background: #f5f5f5; padding: 10px; margin: 10px 0; }
            code { background: #e0e0e0; padding: 2px 5px; }
          </style>
        </head>
        <body>
          <h1>✅ Broken Access Control - Secure Version</h1>
          <p>This application demonstrates proper access control implementation.</p>
          
          <div class="security">
            <strong>✅ SECURITY FEATURES:</strong>
            <ul>
              <li>All endpoints require authentication</li>
              <li>Role-based access control for admin functions</li>
              <li>Resource ownership validation</li>
              <li>Sensitive data filtering</li>
              <li>Access control logging</li>
              <li>Session expiration</li>
            </ul>
          </div>

          <h2>API Endpoints</h2>
          
          <div class="endpoint">
            <strong>POST /api/register</strong> - Create a new user account<br>
            Body: <code>{ "username": "user", "email": "user@example.com" }</code><br>
            Role is always set to "user" by server
          </div>

          <div class="endpoint">
            <strong>POST /api/login</strong> - Login and create session<br>
            Body: <code>{ "username": "alice" }</code>
          </div>

          <div class="endpoint">
            <strong>POST /api/logout</strong> - Logout and invalidate session<br>
            Requires: Authentication
          </div>

          <div class="endpoint">
            <strong>GET /api/users/:id</strong> - Get user profile<br>
            Requires: Authentication + (Own profile OR admin role)
          </div>

          <div class="endpoint">
            <strong>PUT /api/users/:id</strong> - Update user profile<br>
            Body: <code>{ "email": "newemail@example.com" }</code><br>
            Requires: Authentication + (Own profile OR admin role)<br>
            Note: Role cannot be changed via API
          </div>

          <div class="endpoint">
            <strong>GET /api/users/:id/sensitive</strong> - Get sensitive data<br>
            Requires: Authentication + (Own profile OR admin role)
          </div>

          <div class="endpoint">
            <strong>GET /api/admin/users</strong> - List all users (Admin only)<br>
            Requires: Authentication + Admin role
          </div>

          <div class="endpoint">
            <strong>DELETE /api/admin/users/:id</strong> - Delete user (Admin only)<br>
            Requires: Authentication + Admin role
          </div>

          <h2>Security Controls</h2>
          <ul>
            <li><strong>Authentication:</strong> All protected endpoints verify valid session</li>
            <li><strong>Authorization:</strong> Users can only access their own resources</li>
            <li><strong>Role-Based Access:</strong> Admin functions require admin role</li>
            <li><strong>Input Validation:</strong> Server enforces role assignment</li>
            <li><strong>Data Filtering:</strong> Sensitive data excluded from responses</li>
            <li><strong>Audit Logging:</strong> All access attempts are logged</li>
          </ul>

          <h2>Example Usage</h2>
          <pre>
# Register a new user (role is automatically set to "user")
curl -X POST http://localhost:3004/api/register \\
  -H "Content-Type: application/json" \\
  -d '{"username":"testuser","email":"test@example.com"}'

# Login (get session)
curl -X POST http://localhost:3004/api/login \\
  -H "Content-Type: application/json" \\
  -d '{"username":"testuser"}' \\
  -c cookies.txt

# Access your own profile (succeeds)
curl http://localhost:3004/api/users/4 -b cookies.txt

# Try to access another user's profile (fails - not authorized)
curl http://localhost:3004/api/users/1 -b cookies.txt

# Try to access admin endpoint (fails - not admin)
curl http://localhost:3004/api/admin/users -b cookies.txt

# Login as admin
curl -X POST http://localhost:3004/api/login \\
  -H "Content-Type: application/json" \\
  -d '{"username":"admin"}' \\
  -c admin-cookies.txt

# Access admin endpoint (succeeds with admin session)
curl http://localhost:3004/api/admin/users -b admin-cookies.txt
          </pre>
        </body>
        </html>
      `);
      return;
    }

    // Register new user
    // SECURE: Server controls role assignment, never trusts client input
    if (pathname === "/api/register" && method === "POST") {
      const body = await parseBody(request);

      if (!body.username || !body.email) {
        sendJSON(response, 400, { error: "Username and email required" });
        return;
      }

      // Check if username already exists
      const userExists = Array.from(users.values()).some(
        (u) => u.username === body.username,
      );
      if (userExists) {
        sendJSON(response, 409, { error: "Username already exists" });
        return;
      }

      // SECURE: Always assign "user" role, ignore any role specified by client
      const newUser = {
        id: nextUserId++,
        username: body.username,
        email: body.email,
        role: "user", // Always default to user, never trust client
        ssn: "000-00-0000",
        salary: 0,
      };

      users.set(newUser.id, newUser);

      logAccessControl("REGISTER", newUser, "user", true);

      // SECURE: Return sanitized user object without sensitive data
      sendJSON(response, 201, {
        message: "User created successfully",
        user: sanitizeUser(newUser),
      });
      return;
    }

    // Login
    if (pathname === "/api/login" && method === "POST") {
      const body = await parseBody(request);

      const user = Array.from(users.values()).find(
        (u) => u.username === body.username,
      );

      if (!user) {
        logAccessControl(
          "LOGIN",
          { username: body.username },
          "session",
          false,
        );
        sendJSON(response, 401, { error: "Invalid credentials" });
        return;
      }

      // Create secure session with cryptographically random ID
      const sessionIdBuffer = await randomBytesAsync(32);
      const sessionId = sessionIdBuffer.toString("hex");

      sessions.set(sessionId, {
        user,
        createdAt: Date.now(),
        expiresAt: Date.now() + SESSION_DURATION,
      });

      logAccessControl("LOGIN", user, "session", true);

      response.writeHead(200, {
        "Content-Type": "application/json",
        "Set-Cookie": `sessionId=${sessionId}; HttpOnly; Path=/; SameSite=Strict`,
      });
      response.end(
        JSON.stringify({
          message: "Login successful",
          user: sanitizeUser(user),
        }),
      );
      return;
    }

    // Logout
    // SECURE: Properly invalidates session server-side
    if (pathname === "/api/logout" && method === "POST") {
      const currentUser = requireAuth(request, response);
      if (!currentUser) return;

      const cookies = request.headers.cookie || "";
      const sessionMatch = cookies.match(/sessionId=([^;]+)/);

      if (sessionMatch) {
        sessions.delete(sessionMatch[1]);
      }

      logAccessControl("LOGOUT", currentUser, "session", true);

      response.writeHead(200, {
        "Content-Type": "application/json",
        "Set-Cookie": "sessionId=; HttpOnly; Path=/; Max-Age=0",
      });
      response.end(JSON.stringify({ message: "Logout successful" }));
      return;
    }

    // Get user profile
    // SECURE: Requires authentication and authorization
    if (pathname.match(/^\/api\/users\/\d+$/) && method === "GET") {
      const currentUser = requireAuth(request, response);
      if (!currentUser) return;

      const targetUserId = parseInt(pathname.split("/")[3]);

      // SECURE: Check if user is authorized to access this profile
      if (!canAccessUser(currentUser, targetUserId)) {
        logAccessControl(
          "VIEW_USER",
          currentUser,
          `user:${targetUserId}`,
          false,
        );
        sendJSON(response, 403, {
          error: "Access denied: You can only view your own profile",
        });
        return;
      }

      const user = users.get(targetUserId);
      if (!user) {
        sendJSON(response, 404, { error: "User not found" });
        return;
      }

      logAccessControl("VIEW_USER", currentUser, `user:${targetUserId}`, true);

      // SECURE: Return sanitized user data
      sendJSON(response, 200, sanitizeUser(user));
      return;
    }

    // Update user profile
    // SECURE: Requires authentication, authorization, and validates changes
    if (pathname.match(/^\/api\/users\/\d+$/) && method === "PUT") {
      const currentUser = requireAuth(request, response);
      if (!currentUser) return;

      const targetUserId = parseInt(pathname.split("/")[3]);

      // SECURE: Check if user is authorized to modify this profile
      if (!canModifyUser(currentUser, targetUserId)) {
        logAccessControl(
          "MODIFY_USER",
          currentUser,
          `user:${targetUserId}`,
          false,
        );
        sendJSON(response, 403, {
          error: "Access denied: You can only modify your own profile",
        });
        return;
      }

      const user = users.get(targetUserId);
      if (!user) {
        sendJSON(response, 404, { error: "User not found" });
        return;
      }

      const body = await parseBody(request);

      // SECURE: Only allow modifying specific safe fields
      // Role and sensitive fields cannot be changed via this endpoint
      const updatedUser = {
        ...user,
        email: body.email || user.email,
        // role: Explicitly NOT modifiable via API
        // ssn, salary: Not modifiable via this endpoint
      };

      users.set(targetUserId, updatedUser);

      logAccessControl(
        "MODIFY_USER",
        currentUser,
        `user:${targetUserId}`,
        true,
      );

      sendJSON(response, 200, {
        message: "User updated successfully",
        user: sanitizeUser(updatedUser),
      });
      return;
    }

    // Get sensitive user data
    // SECURE: Requires authentication and proper authorization
    if (pathname.match(/^\/api\/users\/\d+\/sensitive$/) && method === "GET") {
      const currentUser = requireAuth(request, response);
      if (!currentUser) return;

      const targetUserId = parseInt(pathname.split("/")[4]);

      // SECURE: Only allow access to own sensitive data or admin can view all
      if (!canAccessUser(currentUser, targetUserId)) {
        logAccessControl(
          "VIEW_SENSITIVE",
          currentUser,
          `user:${targetUserId}`,
          false,
        );
        sendJSON(response, 403, {
          error: "Access denied: You can only view your own sensitive data",
        });
        return;
      }

      const user = users.get(targetUserId);
      if (!user) {
        sendJSON(response, 404, { error: "User not found" });
        return;
      }

      logAccessControl(
        "VIEW_SENSITIVE",
        currentUser,
        `user:${targetUserId}`,
        true,
      );

      // SECURE: Only return sensitive data after proper authorization
      sendJSON(response, 200, {
        id: user.id,
        username: user.username,
        ssn: user.ssn,
        salary: user.salary,
      });
      return;
    }

    // Admin endpoint - list all users
    // SECURE: Requires authentication and admin role
    if (pathname === "/api/admin/users" && method === "GET") {
      const currentUser = requireAuth(request, response);
      if (!currentUser) return;

      // SECURE: Check for admin role
      if (!requireRole(currentUser, "admin")) {
        logAccessControl("LIST_ALL_USERS", currentUser, "admin", false);
        sendJSON(response, 403, {
          error: "Access denied: Admin role required",
        });
        return;
      }

      logAccessControl("LIST_ALL_USERS", currentUser, "admin", true);

      const allUsers = Array.from(users.values()).map(sanitizeUser);
      sendJSON(response, 200, { users: allUsers });
      return;
    }

    // Admin endpoint - delete user
    // SECURE: Requires authentication, admin role, and logs the action
    if (pathname.match(/^\/api\/admin\/users\/\d+$/) && method === "DELETE") {
      const currentUser = requireAuth(request, response);
      if (!currentUser) return;

      // SECURE: Check for admin role
      if (!requireRole(currentUser, "admin")) {
        logAccessControl("DELETE_USER", currentUser, "admin", false);
        sendJSON(response, 403, {
          error: "Access denied: Admin role required",
        });
        return;
      }

      const targetUserId = parseInt(pathname.split("/")[4]);

      if (!users.has(targetUserId)) {
        sendJSON(response, 404, { error: "User not found" });
        return;
      }

      // Prevent deleting your own account
      if (currentUser.id === targetUserId) {
        sendJSON(response, 400, { error: "Cannot delete your own account" });
        return;
      }

      users.delete(targetUserId);

      logAccessControl(
        "DELETE_USER",
        currentUser,
        `user:${targetUserId}`,
        true,
      );

      sendJSON(response, 200, { message: "User deleted successfully" });
      return;
    }

    // 404 Not Found
    sendJSON(response, 404, { error: "Not found" });
  } catch (error) {
    console.error("Error handling request:", error);
    sendJSON(response, 500, { error: "Internal server error" });
  }
};

const server = createServer(handleRequest);

const PORT = process.env.PORT || 3004;
server.listen(PORT, () => {
  console.log(`✅ Secure server running on http://localhost:${PORT}`);
  console.log("🔒 All endpoints protected with proper access controls");
  console.log("📚 Visit http://localhost:${PORT} for documentation");
});
