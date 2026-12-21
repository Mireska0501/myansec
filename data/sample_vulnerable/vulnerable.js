// SAMPLE — INTENTIONALLY VULNERABLE CODE, FOR TESTING ONLY.
// Do NOT use this code in a real application.
const crypto = require("crypto");
const child_process = require("child_process");
const fs = require("fs");

const apiKey = "sk-live-9f8e7d6c5b4a3f2e1d0c"; // VULN: MS-SECRET-001

// VULN: MS-XSS-001 — unescaped output
el.innerHTML = userInput;
document.write(name);

// VULN: MS-SQLI-001 — string-built query
db.query("SELECT * FROM users WHERE id = " + id);

// VULN: MS-CRYPTO-001 — weak hash
const digest = crypto.createHash("md5").update(data).digest("hex");

// VULN: MS-EVAL-001 — code execution
const result = eval(userCode);

// VULN: MS-PATH-001 — path traversal
fs.readFile(BASE + "/" + filename, (err, data) => {});

// VULN: MS-CMDI-001 — command injection
child_process.exec("ls " + dir);

// VULN: MS-SSRF-001 — user-controlled URL
fetch(user_url);

// VULN: MS-RAND-001 — weak random for a secret
const token = String(Math.random());
