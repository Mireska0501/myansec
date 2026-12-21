// Clean reference code. MyanSec must report ZERO findings here.
const apiKey = process.env.API_KEY;

function showName(name) {
  el.textContent = name;
}

function getUser(db, userId) {
  return db.query("SELECT * FROM users WHERE id = ?", [userId]);
}

function makeToken() {
  const buf = new Uint32Array(4);
  crypto.getRandomValues(buf);
  return Array.from(buf).join("-");
}

function fetchStatus() {
  return fetch("https://api.example.com/status");
}

function readFile(name) {
  const allowed = new Set(["report.txt", "summary.txt"]);
  if (!allowed.has(name)) {
    throw new Error("not allowed");
  }
  return fs.readFileSync("./data/" + name, "utf8");
}
