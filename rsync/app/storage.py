"""Small atomic JSON-backed storage and private key storage."""

from __future__ import annotations

import json
import os
import shutil
import tempfile
from collections.abc import Callable
from pathlib import Path
from threading import RLock
from typing import Any, TypeVar

T = TypeVar("T")


class Store:
    """Persist app state in a single atomically replaced JSON document."""

    def __init__(self, data_dir: Path) -> None:
        self.data_dir = data_dir
        self.path = data_dir / "state.json"
        self.keys_dir = data_dir / "keys"
        self._lock = RLock()
        data_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.keys_dir.mkdir(mode=0o700, exist_ok=True)
        # mkdir(mode=...) does not tighten permissions on an existing directory.
        data_dir.chmod(0o700)
        self.keys_dir.chmod(0o700)
        if self.path.exists():
            self.path.chmod(0o600)
        for private_file in self.keys_dir.iterdir():
            if private_file.is_file() and private_file.suffix in {".key", ".known_hosts"}:
                private_file.chmod(0o600)
        # A forced container stop can interrupt TemporaryDirectory cleanup.
        for stale_relay in self.data_dir.glob("relay-*"):
            if stale_relay.is_dir() and not stale_relay.is_symlink():
                shutil.rmtree(stale_relay, ignore_errors=True)
        if not self.path.exists():
            self.write({"remotes": [], "jobs": [], "runs": []})

    def read(self) -> dict[str, Any]:
        with self._lock:
            try:
                value = json.loads(self.path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError) as err:
                raise RuntimeError("Stored app state is unreadable.") from err
            if not isinstance(value, dict):
                raise RuntimeError("Stored app state has an invalid shape.")
            return value

    def write(self, value: dict[str, Any]) -> None:
        with self._lock:
            self.data_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
            fd, temporary_name = tempfile.mkstemp(prefix=".state-", dir=self.data_dir)
            temporary = Path(temporary_name)
            try:
                os.fchmod(fd, 0o600)
                with os.fdopen(fd, "w", encoding="utf-8") as stream:
                    json.dump(value, stream, indent=2, sort_keys=True)
                    stream.flush()
                    os.fsync(stream.fileno())
                temporary.replace(self.path)
                self.path.chmod(0o600)
            finally:
                temporary.unlink(missing_ok=True)

    def update(self, mutate: Callable[[dict[str, Any]], T]) -> T:
        """Apply one read-modify-write operation without losing concurrent updates."""
        with self._lock:
            state = self.read()
            result = mutate(state)
            self.write(state)
            return result

    def save_private_key(self, key_id: str, content: str) -> Path:
        path = self.keys_dir / f"{key_id}.key"
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        return path

    def private_key_path(self, key_id: str) -> Path:
        return self.keys_dir / f"{key_id}.key"

    def delete_private_key(self, key_id: str) -> None:
        self.private_key_path(key_id).unlink(missing_ok=True)
