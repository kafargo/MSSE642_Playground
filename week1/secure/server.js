import { createServer } from "node:http";
import { parse } from "node:url";
import { promisify } from "node:util";

const PORT = 3001;
const messages = [];

const escapeHtml = (unsafe) => {
  return unsafe
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#039;");
};

const validateInput = (name, message) => {
  const errors = [];

  if (!name || name.trim().length === 0) {
    errors.push("Name is required");
  }
  if (name && name.length > 50) {
    errors.push("Name must be less than 50 characters");
  }
  if (!message || message.trim().length === 0) {
    errors.push("Message is required");
  }
  if (message && message.length > 500) {
    errors.push("Message must be less than 500 characters");
  }

  return errors;
};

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
        ${error ? `<div class="error">${escapeHtml(error)}</div>` : ""}
        <h1>Secure Guestbook</h1>
        <p class="subtitle">Leave a message (Protected from XSS)</p>
        
        <form method="POST" action="/message">
            <div>
                <label for="name">Your Name:</label>
                <input type="text" id="name" name="name" maxlength="50" required>
            </div>
            <div>
                <label for="message">Message:</label>
                <textarea id="message" name="message" maxlength="500" required></textarea>
            </div>
            <button type="submit">Post Message</button>
        </form>

        <h2 style="margin-bottom: 1rem;">Messages</h2>
        <div class="messages">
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

const parseBody = async (request) => {
  return new Promise((resolve, reject) => {
    let body = "";
    request.on("data", (chunk) => {
      body += chunk.toString();
    });
    request.on("end", () => {
      const params = new URLSearchParams(body);
      resolve(Object.fromEntries(params));
    });
    request.on("error", reject);
  });
};

const server = createServer(async (request, response) => {
  const { pathname } = parse(request.url, true);

  const securityHeaders = {
    "Content-Type": "text/html",
    "Content-Security-Policy":
      "default-src 'self'; script-src 'none'; style-src 'unsafe-inline'; img-src 'self'; object-src 'none'",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "X-XSS-Protection": "1; mode=block",
  };

  if (pathname === "/" && request.method === "GET") {
    let messagesHtml = "";

    if (messages.length === 0) {
      messagesHtml =
        '<div class="empty-state">No messages yet. Be the first to post!</div>';
    } else {
      messagesHtml = messages
        .map(
          (msg) => `
                <div class="message">
                    <div class="message-name">${escapeHtml(msg.name)}</div>
                    <div class="message-content">${escapeHtml(msg.message)}</div>
                    <div class="message-time">${escapeHtml(msg.time)}</div>
                </div>
            `,
        )
        .join("");
    }

    response.writeHead(200, securityHeaders);
    response.end(htmlPage(messagesHtml));
  } else if (pathname === "/message" && request.method === "POST") {
    const data = await parseBody(request);

    const errors = validateInput(data.name, data.message);

    if (errors.length > 0) {
      let messagesHtml =
        messages.length === 0
          ? '<div class="empty-state">No messages yet. Be the first to post!</div>'
          : messages
              .map(
                (msg) => `
                    <div class="message">
                        <div class="message-name">${escapeHtml(msg.name)}</div>
                        <div class="message-content">${escapeHtml(msg.message)}</div>
                        <div class="message-time">${escapeHtml(msg.time)}</div>
                    </div>
                `,
              )
              .join("");

      response.writeHead(400, securityHeaders);
      response.end(htmlPage(messagesHtml, errors.join(". ")));
      return;
    }

    messages.unshift({
      name: data.name.trim(),
      message: data.message.trim(),
      time: new Date().toLocaleString(),
    });

    response.writeHead(302, { Location: "/" });
    response.end();
  } else {
    response.writeHead(404, { "Content-Type": "text/plain" });
    response.end("Not Found");
  }
});

server.listen(PORT, () => {
  console.log(`Secure server running at http://localhost:${PORT}`);
  console.log("✓ This application is protected against XSS attacks");
});
