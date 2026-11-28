import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))


def run_cli(*args, cwd=None):
    return subprocess.run(
        [sys.executable, "-m", "stableboy", *map(str, args)],
        cwd=str(cwd or ROOT), capture_output=True, text=True,
        # Inherit the full env: Windows needs SYSTEMROOT to initialize Python.
        env=None,
    )


def issue(*args, **overrides):
    """Accept either ``issue(workspace)`` or ``issue(tmp_path, chain, keys)``."""
    if len(args) == 1:
        tmp_path, chain, keys = args[0]
    elif len(args) == 3:
        tmp_path, chain, keys = args
    else:
        raise TypeError("issue expects (workspace) or (tmp_path, chain, keys)")
    cli_args = ["issue", "--keystore", keys, "--chain", chain,
            "--actor", "agent-1", "--counterparty", "vendor-1",
            "--action", "quote", "--amount", "10000", "--currency", "USD",
            "--reference", "PO-1", "--nonce", "n-1"]
    for key, value in overrides.items():
        cli_args.extend([f"--{key.replace('_', '-')}", str(value)])
    return run_cli(*cli_args, cwd=tmp_path)


@pytest.fixture()
def workspace(tmp_path):
    chain = tmp_path / "chain.jsonl"
    keys = tmp_path / "keys.json"
    assert run_cli("init", "--keystore", keys, "--chain", chain,
                   "--keys", "6", cwd=tmp_path).returncode == 0
    return tmp_path, chain, keys
