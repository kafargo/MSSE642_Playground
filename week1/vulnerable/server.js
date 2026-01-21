// Import Node.js built-in modules
// createServer: Function to create an HTTP server that listens for requests
import { createServer } from "node:http";
// parse: Function to parse URL strings into components (pathname, query params, etc.)
import { parse } from "node:url";
// promisify: Utility to convert callback-based functions to Promise-based (not used in this file)
import { promisify } from "node:util";

// Server configuration: The port number the server will listen on
const PORT = 3000;
// In-memory storage: Array to hold all guestbook messages
// WARNING: Data is lost when the server restarts (no persistent storage)
const messages = [];

// Function to generate the complete HTML page
// Arrow function syntax: (parameter) => expression
// Takes 'content' parameter which will be the messages HTML to display
// Returns a template literal (backtick string) containing the full HTML document
const htmlPage = (content) => `
<!DOCTYPE html>
<html lang="en">
<head>
    <!-- HTML5 document declaration -->
    <!-- Character encoding for proper text display -->
    <meta charset="UTF-8">
    <!-- Responsive design: makes page mobile-friendly -->
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Vulnerable Guestbook - XSS Demo</title>
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body {
            font-family: system-ui, -apple-system, sans-serif;
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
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
        .warning {
            background: #ff6b6b;
            color: white;
            padding: 1rem;
            border-radius: 8px;
            margin-bottom: 2rem;
            font-weight: bold;
        }
        h1 {
            color: #667eea;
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
            border-color: #667eea;
        }
        textarea {
            resize: vertical;
            min-height: 100px;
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
        .messages {
            display: flex;
            flex-direction: column;
            gap: 1rem;
        }
        .message {
            background: #f8f9fa;
            padding: 1.5rem;
            border-radius: 8px;
            border-left: 4px solid #667eea;
        }
        .message-name {
            font-weight: bold;
            color: #667eea;
            margin-bottom: 0.5rem;
        }
        .message-content {
            color: #333;
            line-height: 1.6;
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
    </style>
</head>
<body>
    <div class="container">
        <div class="warning">
            ⚠️ VULNERABLE APPLICATION - FOR EDUCATIONAL PURPOSES ONLY
        </div>
        <h1>Guestbook</h1>
        <p class="subtitle">Leave a message (Vulnerable to XSS)</p>
        
        <form method="POST" action="/message">
            <div>
                <label for="name">Your Name:</label>
                <input type="text" id="name" name="name" required>
            </div>
            <div>
                <label for="message">Message:</label>
                <textarea id="message" name="message" required></textarea>
            </div>
            <button type="submit">Post Message</button>
        </form>

        <h2 style="margin-bottom: 1rem;">Messages</h2>
        <div class="messages">
            <!-- VULNERABILITY: ${} template literal directly injects content into HTML -->
            <!-- No encoding or sanitization is performed on user input -->
            <!-- Any HTML/JavaScript in 'content' will be executed by the browser -->
            ${content}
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
  // Parse the URL to extract pathname (/path) and query parameters (?key=value)
  // Destructuring assignment: extracts pathname and query from the parse result
  const { pathname, query } = parse(request.url, true);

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
        .map( // map() transforms each element in the array
          (msg) => `
                <div class="message">
                    <!-- VULNERABILITY: Direct injection of user input without encoding -->
                    <div class="message-name">${msg.name}</div>
                    <div class="message-content">${msg.message}</div>
                    <div class="message-time">${msg.time}</div>
                </div>
            `,
        )
        .join(""); // join() combines all array elements into a single string with no separator
    }

    // Send HTTP response headers
    // 200 = HTTP status code for "OK" (successful request)
    // Content-Type tells the browser this is an HTML document
    response.writeHead(200, { "Content-Type": "text/html" });
    // Send the complete HTML page as the response body and close the connection
    response.end(htmlPage(messagesHtml));
  // ROUTE 2: Handle POST request to "/message" (form submission)
  // POST is used when submitting data to the server
  } else if (pathname === "/message" && request.method === "POST") {
    // Parse the form data from the request body
    // 'await' pauses execution until the Promise resolves with the parsed data
    const data = await parseBody(request);

    // Add new message to the beginning of the array
    // unshift() adds to the start (newest messages appear first)
    // VULNERABILITY: No validation or sanitization of user input
    messages.unshift({
      name: data.name, // User's name - NOT SANITIZED
      message: data.message, // User's message - NOT SANITIZED
      time: new Date().toLocaleString(), // Current date/time formatted as local string
    });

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
  console.log(`Vulnerable server running at http://localhost:${PORT}`);
  console.log(
    "⚠️  This application is intentionally vulnerable to XSS attacks",
  );
});
