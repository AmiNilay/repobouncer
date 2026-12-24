import pytest

from repobouncer.core.security.paths import UnsafePathError, resolve_inside, safe_relative_path
from repobouncer.core.security.process import CommandError, run_command
from repobouncer.core.security.redaction import redact_secret, redact_text

FAKE_AWS = "AKIA" + "ABCDEFGHIJKLMNOP"  # fake, non-real key shape


def test_redact_secret_short_and_long():
    assert redact_secret("hunter2") == "********"
    long = "x" * 5 + "SECRETMIDDLE" + "y" * 5
    red = redact_secret(long)
    assert "SECRETMIDDLE" not in red and len(red) < len(long)
    assert redact_secret("") == ""


def test_redact_text_known_shapes():
    text = f'aws = "{FAKE_AWS}"\npassword = "correct-horse-battery"\n'
    out = redact_text(text)
    assert FAKE_AWS not in out
    assert "correct-horse-battery" not in out


def test_redact_text_private_key_block():
    pem = "-----BEGIN RSA PRIVATE KEY-----\n" + "A" * 120 + "\n-----END RSA PRIVATE KEY-----"
    assert "AAAA" not in redact_text(pem)


def test_redact_leaves_normal_text():
    assert redact_text("def add(a, b): return a + b") == "def add(a, b): return a + b"


@pytest.mark.parametrize("bad", ["../etc/passwd", "/etc/passwd", "a/../../b", "C:/x", ""])
def test_unsafe_paths_rejected(bad):
    with pytest.raises(UnsafePathError):
        safe_relative_path(bad)


def test_resolve_inside_ok(tmp_path):
    assert resolve_inside(tmp_path, "a/b.txt").parent.name == "a"


def test_run_command_no_shell_metacharacters(tmp_path):
    import sys

    proc = run_command([sys.executable, "-c", "import sys;print(sys.argv[1])", "a; echo injected"], cwd=tmp_path)
    assert proc.stdout.decode().strip() == "a; echo injected"


def test_run_command_missing_binary_and_timeout(tmp_path):
    import sys

    with pytest.raises(CommandError):
        run_command(["definitely-not-a-real-binary-xyz"])
    with pytest.raises(CommandError):
        run_command([sys.executable, "-c", "import time;time.sleep(5)"], timeout=0.3)
