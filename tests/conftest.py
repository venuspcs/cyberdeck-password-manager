from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

os.environ.setdefault("CYBERDECK_PASSWORDS_ALLOW_TEST_ORIGIN", "1")


@pytest.fixture
def fast_kdf():
    from cyberdeck_passwords.vault.crypto import ARGON2ID_UUID
    from cyberdeck_passwords.vault.kdbx import KdfParams

    return KdfParams(uuid=ARGON2ID_UUID, iterations=2, memory=8 * 1024 * 1024, parallelism=1)


@pytest.fixture
def vault_path(tmp_path):
    return tmp_path / "vault.kdbx"
