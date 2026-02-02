import { createServer } from "node:http";
import { URL } from "node:url";

// In-memory data storage simulating a database
// Users have different roles (user, admin) and sensitive information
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

// Simple session storage - tracks logged in users
// In a real app, this would use secure session management
const sessions = new Map();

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

// VULNERABILITY: No actual session validation
// This function exists but doesn't properly verify sessions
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
    // Home page with API documentation
    if (pathname === "/" && method === "GET") {
      response.writeHead(200, { "Content-Type": "text/html" });
      response.end(`
        <!DOCTYPE html>
        <html>
        <head>
          <title>Week 3 - Broken Access Control (Vulnerable)</title>
          <style>
            body { font-family: Arial, sans-serif; max-width: 800px; margin: 50px auto; padding: 20px; }
            h1 { color: #d32f2f; }
            .vulnerability { background: #ffebee; padding: 10px; margin: 10px 0; border-left: 4px solid #d32f2f; }
            .endpoint { background: #f5f5f5; padding: 10px; margin: 10px 0; }
            code { background: #e0e0e0; padding: 2px 5px; }
          </style>
        </head>
        <body>
          <h1>🚨 Broken Access Control - Vulnerable Version</h1>
          <p>This application demonstrates various broken access control vulnerabilities.</p>
          
          <div class="vulnerability">
            <strong>⚠️ WARNING:</strong> This is intentionally vulnerable for educational purposes.
          </div>

          <h2>API Endpoints</h2>
          
          <div class="endpoint">
            <strong>POST /api/register</strong> - Create a new user account<br>
            Body: <code>{ "username": "user", "email": "user@example.com", "role": "user" }</code>
          </div>

          <div class="endpoint">
            <strong>POST /api/login</strong> - Login (creates session)<br>
            Body: <code>{ "username": "alice" }</code>
          </div>

          <div class="endpoint">
            <strong>GET /api/users/:id</strong> - Get user profile (IDOR vulnerability)<br>
            Try accessing other users' data by changing the ID
          </div>

          <div class="endpoint">
            <strong>PUT /api/users/:id</strong> - Update user profile (Missing authorization)<br>
            Body: <code>{ "email": "newemail@example.com", "role": "admin" }</code><br>
            Try modifying other users' profiles or elevating privileges
          </div>

          <div class="endpoint">
            <strong>GET /api/users/:id/sensitive</strong> - Get sensitive data (No auth check)<br>
            Exposes SSN and salary without proper authorization
          </div>

          <div class="endpoint">
            <strong>GET /api/admin/users</strong> - List all users (Missing role check)<br>
            Admin endpoint accessible without admin role
          </div>

          <div class="endpoint">
            <strong>DELETE /api/admin/users/:id</strong> - Delete user (No authorization)<br>
            Anyone can delete any user account
          </div>

          <h2>Test Scenarios</h2>
          <ol>
            <li>Register as a regular user</li>
            <li>Try accessing <code>/api/users/1</code> to view another user's profile</li>
            <li>Try accessing <code>/api/admin/users</code> without admin privileges</li>
            <li>Try updating another user's profile via <code>PUT /api/users/2</code></li>
            <li>Try escalating your privileges by setting <code>role: "admin"</code></li>
            <li>Try accessing sensitive data at <code>/api/users/1/sensitive</code></li>
          </ol>

          <h2>Example Usage</h2>
          <pre>
# Register a new user
curl -X POST http://localhost:3003/api/register \\
  -H "Content-Type: application/json" \\
  -d '{"username":"testuser","email":"test@example.com","role":"user"}'

# Login (get session)
curl -X POST http://localhost:3003/api/login \\
  -H "Content-Type: application/json" \\
  -d '{"username":"testuser"}' \\
  -c cookies.txt

# Try to access another user's profile (IDOR)
curl http://localhost:3003/api/users/1 -b cookies.txt

# Try to access admin endpoint
curl http://localhost:3003/api/admin/users -b cookies.txt

# Try to modify another user's profile
curl -X PUT http://localhost:3003/api/users/1 \\
  -H "Content-Type: application/json" \\
  -d '{"email":"hacked@example.com"}' \\
  -b cookies.txt
          </pre>
        </body>
        </html>
      `);
      return;
    }

    // Register new user
    // VULNERABILITY: Allows client to specify role, enabling privilege escalation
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

      // VULNERABILITY: User can specify their own role (including admin)
      const newUser = {
        id: nextUserId++,
        username: body.username,
        email: body.email,
        role: body.role || "user", // Should always default to user, never trust client
        ssn: body.ssn || "000-00-0000",
        salary: body.salary || 0,
      };

      users.set(newUser.id, newUser);

      // VULNERABILITY: Returns sensitive information like SSN
      sendJSON(response, 201, {
        message: "User created successfully",
        user: newUser,
      });
      return;
    }

    // Login
    // VULNERABILITY: Extremely weak authentication - no password required
    if (pathname === "/api/login" && method === "POST") {
      const body = await parseBody(request);

      const user = Array.from(users.values()).find(
        (u) => u.username === body.username,
      );

      if (!user) {
        sendJSON(response, 401, { error: "Invalid credentials" });
        return;
      }

      // Create session
      const sessionId = Math.random().toString(36).substring(2);
      sessions.set(sessionId, user);

      response.writeHead(200, {
        "Content-Type": "application/json",
        "Set-Cookie": `sessionId=${sessionId}; HttpOnly; Path=/`,
      });
      response.end(
        JSON.stringify({
          message: "Login successful",
          user: { id: user.id, username: user.username, role: user.role },
        }),
      );
      return;
    }

    // Get user profile
    // VULNERABILITY: Insecure Direct Object Reference (IDOR)
    // Any authenticated user can view any other user's profile
    if (pathname.match(/^\/api\/users\/\d+$/) && method === "GET") {
      const userId = parseInt(pathname.split("/")[3]);
      const user = users.get(userId);

      if (!user) {
        sendJSON(response, 404, { error: "User not found" });
        return;
      }

      // VULNERABILITY: No check if current user should be able to view this profile
      // Should verify: currentUser.id === userId || currentUser.role === 'admin'
      sendJSON(response, 200, user);
      return;
    }

    // Update user profile
    // VULNERABILITY: Missing authorization - users can modify other users' data
    if (pathname.match(/^\/api\/users\/\d+$/) && method === "PUT") {
      const userId = parseInt(pathname.split("/")[3]);
      const user = users.get(userId);

      if (!user) {
        sendJSON(response, 404, { error: "User not found" });
        return;
      }

      const body = await parseBody(request);

      // VULNERABILITY: No ownership check - any user can modify any profile
      // VULNERABILITY: Allows role modification - privilege escalation
      const updatedUser = {
        ...user,
        email: body.email || user.email,
        role: body.role || user.role, // Should never allow role changes from API
        ssn: body.ssn || user.ssn,
        salary: body.salary || user.salary,
      };

      users.set(userId, updatedUser);

      sendJSON(response, 200, {
        message: "User updated successfully",
        user: updatedUser,
      });
      return;
    }

    // Get sensitive user data
    // VULNERABILITY: No authentication or authorization check
    // Exposes highly sensitive information without any access control
    if (pathname.match(/^\/api\/users\/\d+\/sensitive$/) && method === "GET") {
      const userId = parseInt(pathname.split("/")[4]);
      const user = users.get(userId);

      if (!user) {
        sendJSON(response, 404, { error: "User not found" });
        return;
      }

      // VULNERABILITY: Returns SSN and salary without any authorization
      sendJSON(response, 200, {
        id: user.id,
        username: user.username,
        ssn: user.ssn,
        salary: user.salary,
      });
      return;
    }

    // Admin endpoint - list all users
    // VULNERABILITY: Missing function level access control
    // No role verification - any user can access admin functions
    if (pathname === "/api/admin/users" && method === "GET") {
      // VULNERABILITY: No check for admin role
      // Should verify: currentUser.role === 'admin'

      const allUsers = Array.from(users.values());
      sendJSON(response, 200, { users: allUsers });
      return;
    }

    // Admin endpoint - delete user
    // VULNERABILITY: No authorization check for destructive operation
    if (pathname.match(/^\/api\/admin\/users\/\d+$/) && method === "DELETE") {
      const userId = parseInt(pathname.split("/")[4]);

      // VULNERABILITY: No admin role check
      // VULNERABILITY: No confirmation or audit logging

      if (!users.has(userId)) {
        sendJSON(response, 404, { error: "User not found" });
        return;
      }

      users.delete(userId);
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

const PORT = process.env.PORT || 3003;
server.listen(PORT, () => {
  console.log(`🚨 Vulnerable server running on http://localhost:${PORT}`);
  console.log(
    "⚠️  WARNING: This server has intentional security vulnerabilities",
  );
  console.log("📚 Visit http://localhost:${PORT} for documentation");
});
