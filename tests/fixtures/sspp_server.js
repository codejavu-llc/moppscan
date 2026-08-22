// Minimal vulnerable server reproducing server-side prototype pollution gadgets.
// Usage: node sspp_server.js <port> <mode>   mode = "vuln" | "safe"
//
// Mimics Express behaviour just enough to exercise moppscan's safe SSPP oracles:
//  - POST: deep-merges a JSON body into a config object. In "vuln" mode the merge
//    follows __proto__ (the classic bug); in "safe" mode it guards __proto__.
//  - Invalid JSON -> status taken from a fresh object's (possibly polluted) .status
//    gadget, like Express's error handler reading err.status.
//  - GET /data -> JSON serialized with indentation read from the ("json spaces")
//    prototype gadget.
const http = require("http");

const PORT = parseInt(process.argv[2] || "0", 10);
const MODE = process.argv[3] || "vuln";

function vulnMerge(target, source) {
  for (const key in source) {
    const val = source[key];
    if (val && typeof val === "object") {
      if (!(key in target)) target[key] = {};
      vulnMerge(target[key], val); // follows __proto__ -> pollutes Object.prototype
    } else {
      target[key] = val;
    }
  }
}
function safeMerge(target, source) {
  for (const key in source) {
    if (key === "__proto__" || key === "constructor" || key === "prototype") continue;
    const val = source[key];
    if (val && typeof val === "object") {
      if (!(key in target)) target[key] = {};
      safeMerge(target[key], val);
    } else {
      target[key] = val;
    }
  }
}

const merge = MODE === "safe" ? safeMerge : vulnMerge;
const config = {};

const server = http.createServer((req, res) => {
  if (req.method === "GET" && req.url.startsWith("/data")) {
    const probe = {};
    const spaces = probe["json spaces"] || 0; // prototype gadget
    res.setHeader("Content-Type", "application/json");
    // CORS exposedHeaders gadget
    const exposed = probe["exposedHeaders"];
    if (Array.isArray(exposed)) {
      res.setHeader("Access-Control-Expose-Headers", exposed.join(", "));
    }
    res.end(JSON.stringify({ hello: "world", nested: { a: 1, b: 2 } }, null, spaces));
    return;
  }

  // POST (or anything with a body): parse + merge
  let raw = "";
  req.on("data", (c) => (raw += c));
  req.on("end", () => {
    let parsed;
    try {
      parsed = JSON.parse(raw || "{}");
    } catch (e) {
      // Error handler reads .status gadget, like Express's err.status
      const err = {};
      const status = err.status !== undefined ? err.status : 400;
      res.statusCode = typeof status === "number" ? status : 400;
      res.setHeader("Content-Type", "application/json");
      res.end(JSON.stringify({ error: "invalid json", statusCode: res.statusCode }));
      return;
    }
    merge(config, parsed);
    res.setHeader("Content-Type", "application/json");
    res.end(JSON.stringify({ ok: true, received: Object.keys(parsed) }));
  });
});

server.listen(PORT, "127.0.0.1", () => {
  // Print the actual port so the test can read it.
  console.log("PORT=" + server.address().port);
});
