# SAMPLE — INTENTIONALLY VULNERABLE CODE, FOR TESTING ONLY.
# Do NOT use this code in a real application. MyanSec's scanner
# is expected to flag every line marked VULN below.
import hashlib
import os
import pickle
import random
import subprocess

import requests
import yaml

api_key = "sk-live-9f8e7d6c5b4a3f2e1d0c"  # VULN: MS-SECRET-001

# VULN: MS-SQLI-001 — string-built query
cursor.execute("SELECT * FROM users WHERE id = " + user_id)
cursor.execute(f"SELECT * FROM users WHERE name = '{name}'")

# VULN: MS-CRYPTO-001 — weak hash
digest = hashlib.md5(data.encode()).hexdigest()
digest2 = hashlib.sha1(data.encode()).hexdigest()

# VULN: MS-HASH-001 — weak password hashing
stored = hashlib.md5(password.encode()).hexdigest()

# VULN: MS-DESER-001 — unsafe deserialization
obj = pickle.loads(data)
cfg = yaml.load(f)

# VULN: MS-EVAL-001 — code execution
result = eval(user_input)
exec(user_code)

# VULN: MS-PATH-001 — path traversal
with open(BASE_DIR + "/" + filename) as fh:
    content = fh.read()

# VULN: MS-CMDI-001 — command injection
os.system("ping " + host)
subprocess.run("ls " + user_dir, shell=True)

# VULN: MS-TLS-001 — TLS verification disabled
resp = requests.get(url, verify=False)

# VULN: MS-SSRF-001 — user-controlled URL
data = requests.get(user_url)
more = requests.get(f"https://api.example.com/{endpoint}")

# VULN: MS-RAND-001 — weak random for a secret
token = "".join(random.choice(chars) for _ in range(16))

# VULN: MS-DEBUG-001 — debug mode on
app.run(debug=True)
