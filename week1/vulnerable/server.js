import { createServer } from "node:http";
import { parse } from "node:url";
import { promisify } from "node:util";

const PORT = 3000;
const messages = [];

const htmlPage = (content) => `
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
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
            ${content}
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
  const { pathname, query } = parse(request.url, true);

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
                    <div class="message-name">${msg.name}</div>
                    <div class="message-content">${msg.message}</div>
                    <div class="message-time">${msg.time}</div>
                </div>
            `,
        )
        .join("");
    }

    response.writeHead(200, { "Content-Type": "text/html" });
    response.end(htmlPage(messagesHtml));
  } else if (pathname === "/message" && request.method === "POST") {
    const data = await parseBody(request);

    messages.unshift({
      name: data.name,
      message: data.message,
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
  console.log(`Vulnerable server running at http://localhost:${PORT}`);
  console.log(
    "⚠️  This application is intentionally vulnerable to XSS attacks",
  );
});
