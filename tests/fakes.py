"""Synthetic, non-working credentials for tests. Built at runtime; never real."""
from __future__ import annotations


def fake_github_pat() -> str:
    return "ghp_" + "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zA5"[:36]


def fake_aws_access_key() -> str:
    return "AKIA" + "QWERTYUIOPASDFGH"


def fake_private_key() -> str:
    body = "\n".join(["MIIEowIBAAKCAQEAu1SU1LfVLPHCozMxH2Mo4lgOEePzNm0tRgeLezV6ffAt0gun"] * 4)
    return f"-----BEGIN RSA PRIVATE KEY-----\n{body}\n-----END RSA PRIVATE KEY-----\n"


def fake_generic_api_key() -> str:
    return "k9Xv2LmQ8rTz4WbN7cHd3JfP6sYa1GuE"


def vulnerable_files() -> dict[str, str]:
    """Files that must trigger findings."""
    return {
        "src/settings.py": f'import os\nGITHUB_TOKEN = "{fake_github_pat()}"\n',
        "deploy/aws.env": f"AWS_ACCESS_KEY_ID={fake_aws_access_key()}\n",
        "keys/id_rsa": fake_private_key(),
    }


def safe_files() -> dict[str, str]:
    """Files that must NOT trigger findings (false-positive guard)."""
    return {
        "src/app.py": 'import os\nAPI_KEY = os.environ["API_KEY"]\nPASSWORD = os.getenv("DB_PASSWORD")\n',
        "README.md": "Set `API_KEY` in your environment. Example: API_KEY=<your-key-here>\n",
        "src/math_utils.py": "def add(a, b):\n    return a + b\n",
        "config.example.yaml": "token: ${TOKEN}\npassword: changeme\n",
    }


def insecure_code_files() -> dict[str, str]:
    """Intentionally insecure code (never executed); each file should produce >=1 finding."""
    return {
        "app/cmd.py": (
            "import subprocess\n\n\ndef run(user_cmd):\n"
            "    subprocess.call(user_cmd, shell=True)\n"
        ),
        "app/deser.py": (
            "import pickle\n\n\ndef load(blob):\n    return pickle.loads(blob)\n"
        ),
        "app/crypto.py": (
            "import hashlib\n\n\ndef digest(pw):\n    return hashlib.md5(pw.encode()).hexdigest()\n"
        ),
        "web/eval.js": (
            "function run(req, res) {\n  const out = eval(req.query.code);\n  res.send(out);\n}\n"
        ),
        "web/exec.js": (
            "const { exec } = require('child_process');\n"
            "function run(req, res) {\n  exec('ls ' + req.query.dir, (e, out) => res.send(out));\n}\n"
        ),
        "src/Query.java": (
            "import java.sql.*;\n\npublic class Query {\n"
            "  public ResultSet find(Connection c, String name) throws SQLException {\n"
            "    Statement s = c.createStatement();\n"
            "    return s.executeQuery(\"SELECT * FROM users WHERE name = '\" + name + \"'\");\n  }\n}\n"
        ),
    }


def safe_code_files() -> dict[str, str]:
    """Secure counterparts that should NOT produce security findings."""
    return {
        "app/safe_cmd.py": (
            "import subprocess\n\n\ndef run():\n    subprocess.run([\"ls\", \"-l\"], check=True)\n"
        ),
        "app/safe_hash.py": (
            "import hashlib\n\n\ndef digest(data: bytes) -> str:\n    return hashlib.sha256(data).hexdigest()\n"
        ),
        "app/safe_json.py": "import json\n\n\ndef load(blob):\n    return json.loads(blob)\n",
        "web/safe.js": "function add(a, b) {\n  return a + b;\n}\nmodule.exports = { add };\n",
        "src/SafeQuery.java": (
            "import java.sql.*;\n\npublic class SafeQuery {\n"
            "  public ResultSet find(Connection c, String name) throws SQLException {\n"
            "    PreparedStatement s = c.prepareStatement(\"SELECT * FROM users WHERE name = ?\");\n"
            "    s.setString(1, name);\n    return s.executeQuery();\n  }\n}\n"
        ),
    }
