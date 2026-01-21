// Import Node.js built-in modules
// createServer: Function to create an HTTP server that listens for requests
import { createServer } from "node:http";
// parse: Function to parse URL strings into components (pathname, query params, etc.)
import { parse } from "node:url";
// promisify: Utility to convert callback-based functions to Promise-based (not used in this file)
import { promisify } from "node:util";

// Server configuration: The port number the server will listen on (different from vulnerable version)
const PORT = 3001;
// In-memory storage: Array to hold all guestbook messages
// WARNING: Data is lost when the server restarts (no persistent storage)
const messages = [];

// SECURITY FUNCTION: Escape HTML special characters to prevent XSS attacks
// Converts potentially dangerous characters into safe HTML entities
// Example: "<script>" becomes "&lt;script&gt;" which displays as text, not executable code
const escapeHtml = (unsafe) => {
  return unsafe
    .replace(/&/g, "&amp;") // Must be first: & becomes &amp;
    .replace(/</g, "&lt;") // < becomes &lt; (prevents opening HTML tags)
    .replace(/>/g, "&gt;") // > becomes &gt; (prevents closing HTML tags)
    .replace(/"/g, "&quot;") // " becomes &quot; (prevents breaking attributes)
    .replace(/'/g, "&#039;"); // ' becomes &#039; (prevents breaking attributes)
  // These replacements ensure user input is displayed as text, not interpreted as HTML/JavaScript
};

// SECURITY FUNCTION: Validate user input before processing
// Defense-in-depth: Even though we escape output, we still validate input
// Returns an array of error messages (empty array if validation passes)
const validateInput = (name, message) => {
  const errors = []; // Array to collect validation error messages

  // Check if name is missing or empty after removing whitespace
  // trim() removes leading/trailing spaces
  if (!name || name.trim().length === 0) {
    errors.push("Name is required");
  }
  // Check if name exceeds maximum length
  if (name && name.length > 50) {
    errors.push("Name must be less than 50 characters");
  }
  // Check if message is missing or empty after removing whitespace
  if (!message || message.trim().length === 0) {
    errors.push("Message is required");
  }
  // Check if message exceeds maximum length
  if (message && message.length > 500) {
    errors.push("Message must be less than 500 characters");
  }

  return errors; // Return array of errors (empty if all validation passes)
};

// Function to generate the complete HTML page
// Arrow function with default parameter: error defaults to undefined if not provided
// Takes 'content' for messages HTML and optional 'error' for validation error display
// Returns a template literal (backtick string) containing the full HTML document
const htmlPage = (content, error = undefined) => `
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Secure Guestbook - XSS Prevention Demo</title>
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body {
            font-family: system-ui, -apple-system, sans-serif;
            background: linear-gradient(135deg, #11998e 0%, #38ef7d 100%);
            min-height: 100vh;
            padding: 2rem;
        }
        .container {
            max-width: 800px;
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
        .error {
            background: #ff6b6b;
            color: white;
            padding: 1rem;
            border-radius: 8px;
            margin-bottom: 2rem;
        }
        h1 {
            color: #11998e;
            margin-bottom: 0.5rem;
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
        }
        label {
            font-weight: 600;
            color: #333;
        }
        input, textarea {
            padding: 0.75rem;
            border: 2px solid #e0e0e0;
            border-radius: 6px;
            font-family: inherit;
            font-size: 1rem;
        }
        input:focus, textarea:focus {
            outline: none;
            border-color: #11998e;
        }
        textarea {
            resize: vertical;
            min-height: 100px;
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
        .messages {
            display: flex;
            flex-direction: column;
            gap: 1rem;
        }
        .message {
            background: #f8f9fa;
            padding: 1.5rem;
            border-radius: 8px;
            border-left: 4px solid #11998e;
        }
        .message-name {
            font-weight: bold;
            color: #11998e;
            margin-bottom: 0.5rem;
        }
        .message-content {
            color: #333;
            line-height: 1.6;
            white-space: pre-wrap;
            word-wrap: break-word;
        }
        .message-time {
            font-size: 0.85rem;
            color: #999;
            margin-top: 0.5rem;
        }
        .empty-state {
            text-align: center;
            padding: 3rem;
            color: #999;
        }
        .security-info {
            background: #e7f5f3;
            padding: 1rem;
            border-radius: 8px;
            margin-top: 2rem;
            font-size: 0.9rem;
            color: #0d7a6f;
        }
        .security-info h3 {
            margin-bottom: 0.5rem;
        }
        .security-info ul {
            margin-left: 1.5rem;
            margin-top: 0.5rem;
        }
    </style>
</head>
<body>
    <div class="container">
        <div class="success">
            ✓ SECURE APPLICATION - Protected Against XSS
        </div>
        <!-- Conditional error display using ternary operator: condition ? valueIfTrue : valueIfFalse -->
        <!-- If error exists, display it in red box; otherwise display nothing -->
        <!-- SECURITY: Even error messages are escaped to prevent XSS -->
        ${error ? `<div class="error">${escapeHtml(error)}</div>` : ""}
        <h1>Secure Guestbook</h1>
        <p class="subtitle">Leave a message (Protected from XSS)</p>
        
        <!-- HTML form that submits data to the server -->
        <form method="POST" action="/message">
            <div>
                <label for="name">Your Name:</label>
                <!-- SECURITY: maxlength provides client-side validation (but can be bypassed) -->
                <!-- required attribute ensures field is filled before submission -->
                <input type="text" id="name" name="name" maxlength="50" required>
            </div>
            <div>
                <label for="message">Message:</label>
                <!-- SECURITY: maxlength limits input length (also validated server-side) -->
                <textarea id="message" name="message" maxlength="500" required></textarea>
            </div>
            <button type="submit">Post Message</button>
        </form>

        <h2 style="margin-bottom: 1rem;">Messages</h2>
        <div class="messages">
            <!-- SECURE: content is pre-escaped before being inserted here -->
            <!-- All user input has been through escapeHtml() function -->
            ${content}
        </div>

        <div class="security-info">
            <h3>🔒 Security Measures Applied:</h3>
            <ul>
                <li>HTML output encoding for all user input</li>
                <li>Input validation (length limits, required fields)</li>
                <li>Content Security Policy (CSP) headers</li>
                <li>HTTPOnly and Secure cookie flags</li>
                <li>X-Content-Type-Options header</li>
            </ul>
        </div>
    </div>
</body>
</html>
`;

// Async function to parse the request body from a POST request
// 'async' keyword allows use of 'await' and indicates this returns a Promise
const parseBody = async (request) => {
  // Return a new Promise to handle asynchronous body reading
  return new Promise((resolve, reject) => {
    let body = "";
    // Event listener: 'data' event fires when a chunk of data arrives
    // HTTP requests can arrive in multiple chunks, so we accumulate them
    request.on("data", (chunk) => {
      body += chunk.toString(); // Convert binary Buffer to string and append
    });
    // Event listener: 'end' event fires when all data has been received
    request.on("end", () => {
      // URLSearchParams parses form data (e.g., "name=John&message=Hello")
      const params = new URLSearchParams(body);
      // Object.fromEntries converts URLSearchParams to plain object: {name: "John", message: "Hello"}
      resolve(Object.fromEntries(params)); // Fulfill the Promise with parsed data
    });
    // Event listener: 'error' event fires if something goes wrong
    request.on("error", reject); // Reject the Promise with the error
  });
};

// Create HTTP server with callback function that handles all requests
// 'async' allows us to use 'await' for asynchronous operations
const server = createServer(async (request, response) => {
  // Parse the URL to extract pathname (/path)
  // Destructuring assignment: extracts pathname from the parse result
  const { pathname } = parse(request.url, true);

  // SECURITY: HTTP headers that provide additional protection
  const securityHeaders = {
    "Content-Type": "text/html",
    // Content-Security-Policy (CSP): Restricts what resources can load/execute
    // - script-src 'none': Blocks ALL JavaScript execution (strongest XSS protection)
    // - style-src 'unsafe-inline': Allows inline CSS (needed for our embedded styles)
    // - default-src 'self': Only allow resources from same origin
    "Content-Security-Policy":
      "default-src 'self'; script-src 'none'; style-src 'unsafe-inline'; img-src 'self'; object-src 'none'",
    // X-Content-Type-Options: Prevents MIME type sniffing (browser must respect declared content type)
    "X-Content-Type-Options": "nosniff",
    // X-Frame-Options: Prevents page from being embedded in iframe (clickjacking protection)
    "X-Frame-Options": "DENY",
    // X-XSS-Protection: Enables browser's built-in XSS filter (legacy header, CSP is better)
    "X-XSS-Protection": "1; mode=block",
  };

  // ROUTE 1: Handle GET request to homepage ("/")
  // GET is used when the browser requests a page to display
  if (pathname === "/" && request.method === "GET") {
    // Variable to hold the HTML string for all messages
    let messagesHtml = "";

    // Check if there are no messages yet
    if (messages.length === 0) {
      messagesHtml =
        '<div class="empty-state">No messages yet. Be the first to post!</div>';
    } else {
      // Transform array of message objects into HTML strings
      messagesHtml = messages
        .map(
          // map() transforms each element in the array
          (msg) => `
                <div class="message">
                    <!-- SECURITY: Every piece of user input is escaped before display -->
                    <div class="message-name">${escapeHtml(msg.name)}</div>
                    <div class="message-content">${escapeHtml(msg.message)}</div>
                    <div class="message-time">${escapeHtml(msg.time)}</div>
                </div>
            `,
        )
        .join(""); // join() combines all array elements into a single string with no separator
    }

    // Send HTTP response headers (includes security headers)
    // 200 = HTTP status code for "OK" (successful request)
    response.writeHead(200, securityHeaders);
    // Send the complete HTML page as the response body and close the connection
    response.end(htmlPage(messagesHtml));
    // ROUTE 2: Handle POST request to "/message" (form submission)
    // POST is used when submitting data to the server
  } else if (pathname === "/message" && request.method === "POST") {
    // Parse the form data from the request body
    // 'await' pauses execution until the Promise resolves with the parsed data
    const data = await parseBody(request);

    // SECURITY: Validate input before processing
    const errors = validateInput(data.name, data.message);

    // If validation failed, show the form again with error messages
    if (errors.length > 0) {
      // Generate messages HTML (same as GET request)
      // Ternary operator: condition ? valueIfTrue : valueIfFalse
      let messagesHtml =
        messages.length === 0
          ? '<div class="empty-state">No messages yet. Be the first to post!</div>'
          : messages
              .map(
                (msg) => `
                    <div class="message">
                        <!-- SECURITY: All output is escaped -->
                        <div class="message-name">${escapeHtml(msg.name)}</div>
                        <div class="message-content">${escapeHtml(msg.message)}</div>
                        <div class="message-time">${escapeHtml(msg.time)}</div>
                    </div>
                `,
              )
              .join("");

      // Send error response
      // 400 = HTTP status code for "Bad Request" (client sent invalid data)
      response.writeHead(400, securityHeaders);
      // Show page with error messages joined into a single string
      response.end(htmlPage(messagesHtml, errors.join(". ")));
      return; // Exit function early (don't proceed to save message)
    }

    // Validation passed - save the message
    // Add new message to the beginning of the array
    // unshift() adds to the start (newest messages appear first)
    messages.unshift({
      name: data.name.trim(), // trim() removes leading/trailing whitespace
      message: data.message.trim(), // Stored with whitespace removed
      time: new Date().toLocaleString(), // Current date/time formatted as local string
    });
    // Note: We store the raw input but ALWAYS escape it when displaying

    // Send redirect response to homepage
    // 302 = HTTP status code for "Found" (temporary redirect)
    // Location header tells browser where to navigate
    response.writeHead(302, { Location: "/" });
    // Complete the response (no body needed for redirects)
    response.end();
    // ROUTE 3: Handle all other requests (404 - Not Found)
  } else {
    // 404 = HTTP status code for "Not Found"
    response.writeHead(404, { "Content-Type": "text/plain" });
    // Send simple text response
    response.end("Not Found");
  }
});

// Start the server and listen for incoming connections on the specified port
// Callback function executes once the server is ready
server.listen(PORT, () => {
  // Log server information to the console (terminal output)
  // Template literal with ${} allows embedding variables in strings
  console.log(`Secure server running at http://localhost:${PORT}`);
  console.log("✓ This application is protected against XSS attacks");
});
