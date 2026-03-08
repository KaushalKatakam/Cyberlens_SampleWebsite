// ============================================================
// SAMPLE VULNERABLE APP — FOR SECURITY DEMO PURPOSES ONLY
// This file intentionally contains security vulnerabilities
// to demonstrate cybersecurity scanning capabilities.
// DO NOT deploy this code in any real environment.
// ============================================================

const express = require("express");
const mysql = require("mysql2");
const fs = require("fs");
const path = require("path");
const axios = require("axios");
const serialize = require("node-serialize"); // unsafe deserialization
const { exec } = require("child_process");

const app = express();
app.use(express.json());
app.use(express.urlencoded({ extended: true }));

// ---------------------------------------------------------------
// [VULNERABILITY] Hardcoded secrets in source code
// Detected by: Stage B — secrets pass
// ---------------------------------------------------------------
const DB_PASSWORD = "SuperSecret123!";
const API_KEY = "AIzaSyD-9tSrke72I_LOl9p3gQ8yBelvfKmRg4A"; // hardcoded GCP API key
const JWT_SECRET = "jwt_secret_do_not_share";
const STRIPE_SECRET = "sk_live_4eC39HqLyjWDarjtT1zdp7dc";

// ---------------------------------------------------------------
// DB connection (credentials hardcoded — also a secrets finding)
// ---------------------------------------------------------------
const db = mysql.createConnection({
  host: "localhost",
  user: "root",
  password: DB_PASSWORD, // [VULNERABILITY] hardcoded credential
  database: "app_db",
});

// ---------------------------------------------------------------
// [VULNERABILITY] SQL Injection
// Detected by: HTTP Traffic AI, GCP SOC regex, Stage B — injection pass
// Attack example: GET /user?id=1 OR 1=1--
//                 GET /user?id=1 UNION SELECT username,password FROM users--
// ---------------------------------------------------------------
app.get("/user", (req, res) => {
  const userId = req.query.id;
  // Raw interpolation of user input into SQL — no parameterization
  const query = `SELECT * FROM users WHERE id = ${userId}`;
  db.query(query, (err, results) => {
    if (err) return res.status(500).send(err.message);
    res.json(results);
  });
});

// ---------------------------------------------------------------
// [VULNERABILITY] SQL Injection (login — OR 1=1 bypass)
// Detected by: HTTP Traffic AI, GCP SOC regex (`or 1=1`, `SLEEP()`)
// Attack example: username=' OR '1'='1'--  password=anything
// ---------------------------------------------------------------
app.post("/login", (req, res) => {
  const { username, password } = req.body;
  const query = `SELECT * FROM users WHERE username = '${username}' AND password = '${password}'`;
  db.query(query, (err, results) => {
    if (err) return res.status(500).send(err.message);
    if (results.length > 0) {
      res.json({ success: true, user: results[0] });
    } else {
      // [VULNERABILITY] Verbose auth failure — leaks info for brute-force detection
      res.status(401).json({ error: "Invalid credentials for user: " + username });
    }
  });
});

// ---------------------------------------------------------------
// [VULNERABILITY] XSS — Reflected
// Detected by: HTTP Traffic AI, GCP SOC regex (`<script>`, `onerror=`)
// Attack example: GET /search?q=<script>alert(document.cookie)</script>
// ---------------------------------------------------------------
app.get("/search", (req, res) => {
  const query = req.query.q;
  // User input directly interpolated into HTML response — no encoding
  res.send(`
    <html>
      <body>
        <h2>Search Results for: ${query}</h2>
        <p>No results found.</p>
      </body>
    </html>
  `);
});

// ---------------------------------------------------------------
// [VULNERABILITY] XSS — Stored (via comment endpoint)
// Detected by: GCP SOC regex (`<iframe>`, `javascript:`)
// Attack example: POST /comment  body: { "text": "<iframe src=javascript:alert(1)>" }
// ---------------------------------------------------------------
let comments = [];
app.post("/comment", (req, res) => {
  const comment = req.body.text;
  comments.push(comment); // stored raw, no sanitization
  res.json({ success: true, stored: comment });
});

app.get("/comments", (req, res) => {
  // Renders stored comments without escaping
  const html = comments.map((c) => `<p>${c}</p>`).join("");
  res.send(`<html><body>${html}</body></html>`);
});

// ---------------------------------------------------------------
// [VULNERABILITY] Path Traversal
// Detected by: HTTP Traffic AI, GCP SOC regex (`../`, `/etc/passwd`)
// Attack example: GET /file?name=../../../../etc/passwd
//                 GET /file?name=../../../etc/shadow
// ---------------------------------------------------------------
app.get("/file", (req, res) => {
  const filename = req.query.name;
  // No path sanitization — attacker can walk the directory tree
  const filePath = path.join(__dirname, "uploads", filename);
  fs.readFile(filePath, "utf8", (err, data) => {
    if (err) return res.status(404).send("File not found");
    res.send(data);
  });
});

// ---------------------------------------------------------------
// [VULNERABILITY] Command Injection
// Detected by: Stage B — injection pass (command injection sink)
// Attack example: GET /ping?host=127.0.0.1;cat /etc/passwd
// ---------------------------------------------------------------
app.get("/ping", (req, res) => {
  const host = req.query.host;
  // exec() with unsanitized user input
  exec(`ping -c 1 ${host}`, (err, stdout, stderr) => {
    res.send(`<pre>${stdout || stderr}</pre>`);
  });
});

// ---------------------------------------------------------------
// [VULNERABILITY] Server-Side Request Forgery (SSRF)
// Detected by: Stage B — network_ssrf pass
// Attack example: GET /fetch?url=http://169.254.169.254/latest/meta-data/
//                 GET /fetch?url=http://internal-admin-panel.local/
// ---------------------------------------------------------------
app.get("/fetch", async (req, res) => {
  const url = req.query.url;
  try {
    // No URL allowlist — attacker can probe internal services & cloud metadata
    const response = await axios.get(url);
    res.send(response.data);
  } catch (err) {
    res.status(500).send(err.message);
  }
});

// ---------------------------------------------------------------
// [VULNERABILITY] Insecure Deserialization
// Detected by: Stage B — deserialization pass
// Attack example: POST /restore  body: { "data": "<serialized RCE payload>" }
// node-serialize unserialize() executes embedded IIFE functions
// ---------------------------------------------------------------
app.post("/restore", (req, res) => {
  const data = req.body.data;
  // Dangerous: node-serialize.unserialize() with user data allows RCE
  const obj = serialize.unserialize(data);
  res.json({ restored: obj });
});

// ---------------------------------------------------------------
// [VULNERABILITY] Broken Access Control / Missing Auth Check
// Detected by: Stage B — authz pass
// Any user (or unauthenticated request) can reach the admin panel
// ---------------------------------------------------------------
app.get("/admin/users", (req, res) => {
  // No authentication or role check whatsoever
  db.query("SELECT id, username, email, role FROM users", (err, results) => {
    if (err) return res.status(500).send(err.message);
    res.json(results);
  });
});

app.delete("/admin/user/:id", (req, res) => {
  // No auth check — anyone can delete any user
  const id = req.params.id;
  db.query(`DELETE FROM users WHERE id = ${id}`, (err) => {
    if (err) return res.status(500).send(err.message);
    res.json({ deleted: id });
  });
});

// ---------------------------------------------------------------
// [VULNERABILITY] Privilege Escalation
// Detected by: Stage B — authz pass
// A normal user can pass role=admin in the request body
// ---------------------------------------------------------------
app.post("/register", (req, res) => {
  const { username, password, role } = req.body;
  // role is accepted directly from user input — should be hardcoded server-side
  const query = `INSERT INTO users (username, password, role) VALUES ('${username}', '${password}', '${role}')`;
  db.query(query, (err) => {
    if (err) return res.status(500).send(err.message);
    res.json({ success: true });
  });
});

// ---------------------------------------------------------------
// [VULNERABILITY] Insecure File Write / Arbitrary File Access
// Detected by: Stage B — file_io pass
// Attack example: POST /upload  { "filename": "../../server.js", "content": "..." }
// ---------------------------------------------------------------
app.post("/upload", (req, res) => {
  const { filename, content } = req.body;
  // No path validation — attacker can overwrite arbitrary files
  const dest = path.join(__dirname, "uploads", filename);
  fs.writeFile(dest, content, (err) => {
    if (err) return res.status(500).send(err.message);
    res.json({ saved: dest });
  });
});

// ---------------------------------------------------------------
// [VULNERABILITY] Template Injection (simulated via eval)
// Detected by: Stage B — injection pass (template injection sink)
// Attack example: GET /render?tpl={{7*7}}  or  ?tpl=process.env
// ---------------------------------------------------------------
app.get("/render", (req, res) => {
  const tpl = req.query.tpl;
  try {
    // eval() on user input = remote code execution
    const result = eval("`" + tpl + "`");
    res.send(result);
  } catch (e) {
    res.status(500).send(e.message);
  }
});

// ---------------------------------------------------------------
// [VULNERABILITY] IAM / Credential Abuse simulation
// Detected by: GCP SOC — IAM Drift (setIAM, bind patterns)
// Leaks a service account token in response
// ---------------------------------------------------------------
app.get("/service-account-token", (req, res) => {
  // Leaking service account credentials in a public endpoint
  res.json({
    type: "service_account",
    project_id: "my-prod-project",
    private_key_id: "key-123456",
    private_key: "-----BEGIN RSA PRIVATE KEY-----\nMIIE...[truncated]...\n-----END RSA PRIVATE KEY-----",
    client_email: "app-service@my-prod-project.iam.gserviceaccount.com",
  });
});

// ---------------------------------------------------------------
// [VULNERABILITY] Error Surge — verbose 500 errors exposing stack traces
// Detected by: GCP SOC — Error Surge (5xx + ERROR severity)
// ---------------------------------------------------------------
app.get("/crash", (req, res) => {
  try {
    // Intentional crash — exposes full stack trace to client
    null.property;
  } catch (err) {
    res.status(500).json({
      error: err.message,
      stack: err.stack, // [VULNERABILITY] never expose stack traces in production
    });
  }
});

app.listen(3000, () => console.log("Demo app running on :3000"));
