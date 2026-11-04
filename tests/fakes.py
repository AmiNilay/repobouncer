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
