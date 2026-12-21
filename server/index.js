"use strict";

// Minimal API shell. This service deliberately does not fetch submitted URLs.
// A real scanner requires a separately isolated worker and controlled egress.
const http = require("node:http");

const PORT = Number(process.env.PORT || 3000);
const HOST = process.env.HOST || "127.0.0.1";

const headers = {
  "Content-Type": "application/json; charset=utf-8",
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "DENY",
  "Referrer-Policy": "no-referrer",
  "Cache-Control": "no-store"
};

const server = http.createServer((req, res) => {
  if (req.method === "GET" && req.url === "/api/health") {
    res.writeHead(200, headers);
    res.end(JSON.stringify({
      status: "ok",
      service: "deep-link-intelligence",
      scanEngine: "NOT_CONFIGURED",
      remoteFetching: false
    }));
    return;
  }

  if (req.url && req.url.startsWith("/api/")) {
    res.writeHead(501, headers);
    res.end(JSON.stringify({
      error: "NOT_CONFIGURED",
      message: "Remote inspection is not available. No target URL was fetched."
    }));
    return;
  }

  res.writeHead(404, headers);
  res.end(JSON.stringify({ error: "NOT_FOUND" }));
});

server.listen(PORT, HOST, () => {
  console.log(`DLI API shell listening on http://${HOST}:${PORT}`);
});