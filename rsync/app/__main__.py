"""Start the Home Assistant ingress app and scheduled transfers."""

from __future__ import annotations

import json
import logging
import re
import shlex
from pathlib import Path
from typing import Any
from uuid import uuid4

from .models import Endpoint, Root
from .scheduler import Scheduler
from .services import SAFE_RSYNC_OPTIONS, AppService
from .storage import Store
from .web import run_http


def _read_options(path: Path) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except OSError, json.JSONDecodeError:
        return {}
    return value if isinstance(value, dict) else {}


def _configured_roots(
    values: Any,
    mapped_roots: tuple[Path, ...] = (Path("/config"), Path("/share"), Path("/backup"), Path("/media")),
) -> list[Root]:
    """Keep user-configured roots inside the directories mapped by Supervisor."""
    if not isinstance(values, list):
        raise ValueError("Configured local roots must be a list.")
    resolved_mounts = [root.resolve(strict=True) for root in mapped_roots]
    roots: list[Root] = []
    seen_ids: set[str] = set()
    for value in values:
        if not isinstance(value, dict):
            raise ValueError("Each configured local root must be an object.")
        root = Root.from_mapping(value)
        resolved = root.path.resolve(strict=False)
        try:
            if not any(resolved == mount or resolved.is_relative_to(mount) for mount in resolved_mounts):
                raise ValueError(f"Configured root {root.id!r} is outside mapped storage.")
        except OSError as err:
            raise ValueError(f"Configured root {root.id!r} is not accessible.") from err
        if not root.id or root.id in seen_ids or not root.label:
            raise ValueError("Configured local roots need unique IDs and non-empty labels.")
        seen_ids.add(root.id)
        roots.append(Root(root.id, root.label, resolved))
    return roots


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    options = _read_options(Path("/data/options.json"))
    configured_roots = options.get(
        "roots",
        [
            {"id": "config", "label": "Home Assistant configuration", "path": "/config"},
            {"id": "share", "label": "Shared files", "path": "/share"},
            {"id": "backup", "label": "Backups", "path": "/backup"},
            {"id": "media", "label": "Media and mounted drives", "path": "/media"},
        ],
    )
    roots = _configured_roots(configured_roots)
    store = Store(Path("/data"))
    _migrate_legacy_options(options, store, roots)
    service = AppService(store, roots)
    scheduler = Scheduler(service)
    scheduler.start()
    try:
        run_http(service, Path("/app/static"))
    finally:
        scheduler.stop()


def _migrate_legacy_options(options: dict[str, Any], store: Store, roots: list[Root]) -> None:
    """Import the previous single-remote config without enabling old delete flags."""
    if not options.get("remote_host") or not options.get("username"):
        return
    state = store.read()
    if state.get("remotes") or state.get("jobs"):
        return
    host = str(options.get("remote_host", ""))
    username = str(options.get("username", ""))
    try:
        port = int(options.get("remote_port") or 22)
    except TypeError, ValueError:
        port = 0
    if (
        not re.fullmatch(r"[A-Za-z0-9._:-]+", host)
        or host.startswith("-")
        or not re.fullmatch(r"[A-Za-z0-9_.-]+", username)
        or not 1 <= port <= 65535
    ):
        state.setdefault("notices", []).append(
            "Legacy remote settings were found but could not be imported safely. "
            "Re-add the remote using the setup wizard."
        )
        store.write(state)
        return
    key_path = Path(str(options.get("private_key_file", "")))
    try:
        private_key = key_path.read_text(encoding="utf-8")
    except OSError:
        state.setdefault("notices", []).append(
            "Legacy remote settings were found, but the existing SSH key could not be read. "
            "Add the remote again in the setup wizard."
        )
        store.write(state)
        return

    remote_id, key_id = uuid4().hex, uuid4().hex
    store.save_private_key(key_id, private_key)
    state["remotes"] = [
        {
            "id": remote_id,
            "name": "Imported remote",
            "host": host,
            "port": port,
            "username": username,
            "key_id": key_id,
            "host_key": None,
            "allow_classical_fallback": False,
        }
    ]
    migrated_jobs: list[dict[str, Any]] = []
    notes = [
        "Imported the previous single-remote configuration. "
        "Verify the remote host fingerprint before running transfers.",
        "Legacy delete behavior was disabled during migration. "
        "Review each transfer before enabling destination mirroring.",
    ]
    for folder in options.get("folders", []):
        if not isinstance(folder, dict):
            continue
        local_path = Path(str(folder.get("local", "")))
        matching_root = None
        relative = ""
        for root in roots:
            try:
                relative = (
                    str(local_path.resolve(strict=False).relative_to(root.path.resolve(strict=False))) or "."
                )
                matching_root = root
                break
            except ValueError:
                continue
        if matching_root is None or not folder.get("remote"):
            notes.append(f"Skipped legacy folder outside the configured path roots: {local_path}")
            continue
        try:
            raw_options = shlex.split(str(folder.get("options") or "-a --compress --partial"))
        except ValueError:
            raw_options = []
        safe_options = [option for option in raw_options if option in SAFE_RSYNC_OPTIONS]
        local = Endpoint("local", relative, root_id=matching_root.id)
        remote = Endpoint("remote", str(folder["remote"]), remote_id=remote_id)
        direction = str(folder.get("direction", "push")).lower()
        source, destination = (remote, local) if direction == "pull" else (local, remote)
        migrated_jobs.append(
            {
                "id": uuid4().hex,
                "name": f"Imported transfer {len(migrated_jobs) + 1}",
                "source": {
                    "kind": source.kind,
                    "path": source.path,
                    "remote_id": source.remote_id,
                    "root_id": source.root_id,
                },
                "destination": {
                    "kind": destination.kind,
                    "path": destination.path,
                    "remote_id": destination.remote_id,
                    "root_id": destination.root_id,
                },
                "options": safe_options or ["-a", "--human-readable", "--partial"],
                "delete": False,
                "schedule": None,
                "timezone": "UTC",
                "enabled": True,
            }
        )
    state["jobs"] = migrated_jobs
    state["notices"] = notes
    store.write(state)


if __name__ == "__main__":
    main()
