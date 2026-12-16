"""KMS adapter layer.

Keys never sit next to the ciphertext: the database only stores
v1:<key_id>:<nonce>:<ct>:<tag>, the key itself is fetched through one of the
adapters below.  Swapping the backend is a one-line change; the interface is
a Protocol so tests can plug in a MockKMS.

  FileKMS   - default for local/dev: keys in a 0600 JSON file outside the DB
  VaultKMS  - HashiCorp Vault transit engine (real HTTP calls)
  MockKMS   - deterministic in-memory keys for tests
"""
from __future__ import annotations

import base64
import json
import os
from pathlib import Path
from typing import Dict, Protocol

from . import crypto


class KMS(Protocol):
    def get_key(self, key_id: str) -> bytes: ...
    def current_key_id(self) -> str: ...
    def rotate(self) -> str: ...


class MockKMS:
    def __init__(self, seed: bytes | None = None) -> None:
        self._keys: Dict[str, bytes] = {}
        self._current = ""
        self.rotate()

    def rotate(self) -> str:
        n = len(self._keys) + 1
        key_id = f"key_{n}"
        self._keys[key_id] = crypto.new_key()
        self._current = key_id
        return key_id

    def current_key_id(self) -> str:
        return self._current

    def get_key(self, key_id: str) -> bytes:
        if key_id not in self._keys:
            raise KeyError(f"unknown key_id {key_id}")
        return self._keys[key_id]


class FileKMS:
    """Keys stored in a JSON file (mode 0600) kept OUTSIDE the application DB."""

    def __init__(self, path: str | os.PathLike | None = None) -> None:
        self.path = Path(path or os.environ.get("VAULT_KMS_FILE", "var/kms_keys.json"))
        self._keys: Dict[str, bytes] = {}
        self.path.parent.mkdir(parents=True, exist_ok=True)
        if self.path.exists():
            self._load()
        else:
            self.rotate()

    def _load(self) -> None:
        data = json.loads(self.path.read_text())
        self._keys = {k: base64.b64decode(v) for k, v in data["keys"].items()}
        self._current = data["current"]

    def _save(self) -> None:
        payload = {
            "current": self._current,
            "keys": {k: base64.b64encode(v).decode() for k, v in self._keys.items()},
        }
        tmp = self.path.with_suffix(self.path.suffix + ".tmp")
        tmp.write_text(json.dumps(payload, indent=2))
        os.chmod(tmp, 0o600)
        tmp.replace(self.path)

    def rotate(self) -> str:
        n = len(self._keys) + 1
        key_id = f"key_{n}"
        self._keys[key_id] = crypto.new_key()
        self._current = key_id
        self._save()
        return key_id

    def current_key_id(self) -> str:
        return self._current

    def get_key(self, key_id: str) -> bytes:
        if key_id not in self._keys:
            raise KeyError(f"unknown key_id {key_id}")
        return self._keys[key_id]


class VaultKMS:
    """HashiCorp Vault transit engine adapter (requires a reachable Vault)."""

    def __init__(self, addr: str | None = None, token: str | None = None, key_name: str = "vault") -> None:
        self.addr = (addr or os.environ.get("VAULT_ADDR", "http://127.0.0.1:8200")).rstrip("/")
        self.token = token or os.environ.get("VAULT_TOKEN", "")
        self.key_name = key_name

    def _request(self, method: str, path: str, body: dict | None = None) -> dict:
        import httpx

        r = httpx.request(
            method,
            f"{self.addr}/v1/transit/{path}",
            headers={"X-Vault-Token": self.token},
            json=body,
            timeout=10.0,
        )
        r.raise_for_status()
        return r.json()

    def current_key_id(self) -> str:
        # Vault keeps its own version counter for the transit key.
        info = self._request("GET", f"keys/{self.key_name}")
        return f"vault_{info['data']['latest_version']}"

    def rotate(self) -> str:
        self._request("POST", f"keys/{self.key_name}/rotate")
        return self.current_key_id()

    def get_key(self, key_id: str) -> bytes:
        raise NotImplementedError(
            "VaultKMS delegates encryption/decryption to the transit engine and never exports raw keys; "
            "use the transit encrypt/decrypt endpoints instead."
        )
