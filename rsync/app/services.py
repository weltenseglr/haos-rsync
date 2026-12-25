"""Remote, path, key, and rsync operations."""

from __future__ import annotations

import base64
import hashlib
import logging
import os
import re
import selectors
import shlex
import shutil
import signal
import subprocess
import tempfile
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from pathlib import Path
from threading import Lock
from typing import Any

from .models import (
    AppError,
    Endpoint,
    HostKeyMismatchError,
    NotFoundError,
    PostQuantumNegotiationError,
    Remote,
    Root,
    TransferError,
    TransferJob,
    ValidationError,
    new_id,
)
from .storage import Store

LOGGER = logging.getLogger("guided_rsync.transfer")
PQ_KEX = "mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com"
HOST_RE = re.compile(r"^[A-Za-z0-9._:-]+$")
SAFE_RSYNC_OPTIONS = {
    "-a",
    "-r",
    "-t",
    "-v",
    "-z",
    "-h",
    "--archive",
    "--recursive",
    "--human-readable",
    "--partial",
    "--compress",
    "--checksum",
    "--update",
    "--ignore-existing",
    "--whole-file",
    "--itemize-changes",
}


class AppService:
    """Business operations used by the ingress UI and scheduler."""

    def __init__(self, store: Store, roots: list[Root]) -> None:
        self.store = store
        self.roots = {root.id: root for root in roots}
        self.timezone = os.environ.get("TZ", "UTC")
        self._active: set[str] = set()
        self._active_lock = Lock()
        self._relay_lock = Lock()
        self._executor = ThreadPoolExecutor(max_workers=2, thread_name_prefix="rsync-manual")

    def list_remotes(self) -> list[dict[str, Any]]:
        state = self.store.read()
        return [
            self._public_remote(Remote.from_mapping(item))
            | {
                "rotation_pending": bool(item.get("pending_key_id")),
                "pending_public_key": item.get("pending_public_key"),
            }
            for item in state.get("remotes", [])
        ]

    def create_remote(self, value: dict[str, Any]) -> dict[str, Any]:
        name = self._required(value, "name")[:100]
        host = self._required(value, "host")
        username = self._required(value, "username")
        port = self._port(value.get("port", 22))
        self._validate_host(host)
        if not re.fullmatch(r"[A-Za-z0-9_.-]+", username):
            raise ValidationError("Username may contain letters, numbers, dots, underscores, and hyphens.")

        key_id = new_id()
        key_path = self.store.private_key_path(key_id)
        pasted_key = value.get("private_key")
        if pasted_key:
            if not isinstance(pasted_key, str) or "PRIVATE KEY" not in pasted_key:
                raise ValidationError("Paste a complete SSH private key, including its BEGIN and END lines.")
            self.store.save_private_key(key_id, pasted_key.strip() + "\n")
            public_key = self._derive_public_key(key_path)
        else:
            self._run(
                [
                    "ssh-keygen",
                    "-q",
                    "-t",
                    "ed25519",
                    "-N",
                    "",
                    "-C",
                    f"guided-rsync:{name}",
                    "-f",
                    str(key_path),
                ]
            )
            public_key = key_path.with_suffix(".key.pub").read_text(encoding="utf-8").strip()
            key_path.with_suffix(".key.pub").unlink(missing_ok=True)

        remote = Remote(new_id(), name, host, port, username, key_id)
        state = self.store.read()
        state["remotes"].append(self._remote_dict(remote))
        self.store.write(state)
        return self._public_remote(remote) | {"public_key": public_key}

    def update_remote(self, remote_id: str, value: dict[str, Any]) -> dict[str, Any]:
        remotes = self._remotes()
        for index, remote in enumerate(remotes):
            if remote.id != remote_id:
                continue
            updated = Remote(
                id=remote.id,
                name=str(value.get("name", remote.name))[:100],
                host=str(value.get("host", remote.host)),
                port=self._port(value.get("port", remote.port)),
                username=str(value.get("username", remote.username)),
                key_id=remote.key_id,
                host_key=value.get("host_key", remote.host_key),
                allow_classical_fallback=bool(
                    value.get("allow_classical_fallback", remote.allow_classical_fallback)
                ),
            )
            self._validate_host(updated.host)
            if not re.fullmatch(r"[A-Za-z0-9_.-]+", updated.username):
                raise ValidationError(
                    "Username may contain letters, numbers, dots, underscores, and hyphens."
                )
            if not updated.name:
                raise ValidationError("Remote name is required.")
            state = self.store.read()
            replacement = self._remote_dict(updated)
            for pending_field in ("pending_key_id", "pending_public_key"):
                if pending_field in state["remotes"][index]:
                    replacement[pending_field] = state["remotes"][index][pending_field]
            state["remotes"][index] = replacement
            self.store.write(state)
            return self._public_remote(updated)
        raise NotFoundError("Remote not found.")

    def public_key(self, remote_id: str) -> str:
        remote = next((item for item in self._remotes() if item.id == remote_id), None)
        if remote is None:
            raise NotFoundError("Remote not found.")
        return self._derive_public_key(self.store.private_key_path(remote.key_id))

    def export_private_key(self, remote_id: str) -> str:
        """Return a remote's key only for an explicit export request; never log it."""
        remote = self._remote(remote_id, require_host_key=False)
        try:
            return self.store.private_key_path(remote.key_id).read_text(encoding="utf-8")
        except OSError as err:
            raise TransferError("The private key is unavailable for export.") from err

    def begin_key_rotation(self, remote_id: str) -> dict[str, Any]:
        remotes = self._remotes()
        for index, remote in enumerate(remotes):
            if remote.id != remote_id:
                continue
            existing = self.store.read()["remotes"][index]
            if existing.get("pending_key_id"):
                raise ValidationError("A key rotation is already waiting for confirmation.")
            key_id = new_id()
            key_path = self.store.private_key_path(key_id)
            self._run(
                [
                    "ssh-keygen",
                    "-q",
                    "-t",
                    "ed25519",
                    "-N",
                    "",
                    "-C",
                    f"guided-rsync:{remote.name}",
                    "-f",
                    str(key_path),
                ]
            )
            public_key = key_path.with_suffix(".key.pub").read_text(encoding="utf-8").strip()
            key_path.with_suffix(".key.pub").unlink(missing_ok=True)
            state = self.store.read()
            state["remotes"][index]["pending_key_id"] = key_id
            state["remotes"][index]["pending_public_key"] = public_key
            self.store.write(state)
            old_known_hosts = self._known_hosts_path(remote)
            if old_known_hosts.exists():
                new_known_hosts = self.store.keys_dir / f"{key_id}.known_hosts"
                new_known_hosts.write_bytes(old_known_hosts.read_bytes())
                new_known_hosts.chmod(0o600)
            return self._public_remote(remote) | {"public_key": public_key}
        raise NotFoundError("Remote not found.")

    def finish_key_rotation(self, remote_id: str) -> dict[str, Any]:
        state = self.store.read()
        with self._active_lock:
            active_job_ids = set(self._active)
        for item in state.get("remotes", []):
            if item.get("id") != remote_id:
                continue
            if any(
                job.get("id") in active_job_ids and self._job_uses_remote(job, remote_id)
                for job in state.get("jobs", [])
            ):
                raise ValidationError(
                    "Wait for transfers using this remote to finish before activating the new key."
                )
            pending_key_id = item.get("pending_key_id")
            if not pending_key_id:
                raise ValidationError("Start key rotation before confirming it.")
            pending_remote = Remote.from_mapping(item)  # includes the existing connection identity
            pending_remote = Remote(
                pending_remote.id,
                pending_remote.name,
                pending_remote.host,
                pending_remote.port,
                pending_remote.username,
                str(pending_key_id),
                pending_remote.host_key,
                pending_remote.allow_classical_fallback,
            )
            self._test_remote(pending_remote)
            old_key_id = str(item["key_id"])
            item["key_id"] = pending_key_id
            item.pop("pending_key_id", None)
            item.pop("pending_public_key", None)
            self.store.write(state)
            self.store.delete_private_key(old_key_id)
            (self.store.keys_dir / f"{old_key_id}.known_hosts").unlink(missing_ok=True)
            return self._public_remote(Remote.from_mapping(item))
        raise NotFoundError("Remote not found.")

    def cancel_key_rotation(self, remote_id: str) -> None:
        state = self.store.read()
        for item in state.get("remotes", []):
            if item.get("id") != remote_id:
                continue
            pending_key_id = item.pop("pending_key_id", None)
            item.pop("pending_public_key", None)
            self.store.write(state)
            if pending_key_id:
                self.store.delete_private_key(str(pending_key_id))
                (self.store.keys_dir / f"{pending_key_id}.known_hosts").unlink(missing_ok=True)
            return
        raise NotFoundError("Remote not found.")

    def delete_remote(self, remote_id: str) -> None:
        state = self.store.read()
        matching = [Remote.from_mapping(item) for item in state["remotes"] if item["id"] == remote_id]
        if not matching:
            raise NotFoundError("Remote not found.")
        if any(self._job_uses_remote(job, remote_id) for job in state.get("jobs", [])):
            raise ValidationError("Remove or update transfers using this remote first.")
        raw_remote = next(item for item in state["remotes"] if item["id"] == remote_id)
        state["remotes"] = [item for item in state["remotes"] if item["id"] != remote_id]
        self.store.write(state)
        self.store.delete_private_key(matching[0].key_id)
        if raw_remote.get("pending_key_id"):
            self.store.delete_private_key(str(raw_remote["pending_key_id"]))
        (self.store.private_key_path(matching[0].key_id).with_suffix(".key.pub")).unlink(missing_ok=True)
        (self.store.keys_dir / f"{matching[0].key_id}.known_hosts").unlink(missing_ok=True)
        if raw_remote.get("pending_key_id"):
            (self.store.keys_dir / f"{raw_remote['pending_key_id']}.known_hosts").unlink(missing_ok=True)

    def discover_host_key(self, remote_id: str) -> dict[str, str]:
        remote = self._remote(remote_id, require_host_key=False)
        result = self._run(
            ["ssh-keyscan", "-T", "8", "-p", str(remote.port), remote.host], timeout=10, check=False
        )
        lines = [line for line in result.stdout.splitlines() if line and not line.startswith("#")]
        if result.returncode != 0 or not lines:
            raise TransferError("Could not read an SSH host key. Check the address and port.")
        line = lines[0]
        fingerprint = self._fingerprint(line)
        return {"candidate": line, "fingerprint": fingerprint}

    def confirm_host_key(self, remote_id: str, candidate: str, fingerprint: str) -> dict[str, Any]:
        if "\n" in candidate or "\r" in candidate:
            raise ValidationError("Confirm one host-key fingerprint at a time.")
        if self._fingerprint(candidate) != fingerprint:
            raise ValidationError("Fingerprint does not match the candidate host key.")
        remote = self._remote(remote_id, require_host_key=False)
        candidate_host = candidate.split(maxsplit=1)[0]
        expected_host = remote.host if remote.port == 22 else f"[{remote.host}]:{remote.port}"
        if candidate_host != expected_host:
            raise ValidationError("Host key candidate is for a different host or port.")
        known_hosts_path = self._known_hosts_path(remote)
        known_hosts_path.write_text(candidate + "\n", encoding="utf-8")
        known_hosts_path.chmod(0o600)
        return self.update_remote(remote_id, {"host_key": fingerprint})

    def test_remote(self, remote_id: str) -> dict[str, Any]:
        remote = self._remote(remote_id)
        return self._test_remote(remote)

    def _test_remote(self, remote: Remote) -> dict[str, Any]:
        if not remote.host_key:
            raise ValidationError("Confirm this remote’s host-key fingerprint first.")
        result = self._run(self._ssh_command(remote, ["true"], verbose=True), timeout=15, check=False)
        if result.returncode != 0:
            if "REMOTE HOST IDENTIFICATION HAS CHANGED" in result.stderr:
                raise HostKeyMismatchError(
                    "The remote host key changed. Verify its new fingerprint before reconnecting."
                )
            if "no matching key exchange method" in result.stderr or "Unable to negotiate" in result.stderr:
                raise PostQuantumNegotiationError(
                    "This remote does not support a post-quantum SSH handshake. "
                    "Upgrade its SSH server, or explicitly allow classical SSH for this remote."
                )
            raise TransferError(
                "Connection failed. Check the account, public-key installation, and remote SSH service."
            )
        kex = self._negotiated_kex(result.stderr)
        pq_ok = self._is_pq(kex)
        if not pq_ok and not remote.allow_classical_fallback:
            raise PostQuantumNegotiationError(
                "The remote negotiated a classical handshake. "
                "Upgrade its SSH server or deliberately allow classical SSH for this remote."
            )
        return {"ok": True, "negotiated_kex": kex, "post_quantum": pq_ok}

    def list_local_paths(self, root_id: str, relative_path: str = "") -> list[dict[str, Any]]:
        root = self.roots.get(root_id)
        if root is None:
            raise NotFoundError("Path root not found.")
        directory = self._local_path(root_id, relative_path or ".")
        if not directory.is_dir():
            raise ValidationError("Choose a folder to browse.")
        entries = []
        for child in sorted(directory.iterdir(), key=lambda item: (not item.is_dir(), item.name.casefold())):
            try:
                child.resolve(strict=False).relative_to(root.path.resolve())
            except ValueError:
                continue
            entries.append(
                {"name": child.name, "path": str(child.relative_to(root.path)), "directory": child.is_dir()}
            )
        return entries

    def public_roots(self) -> list[dict[str, str]]:
        return [{"id": root.id, "label": root.label} for root in self.roots.values()]

    def list_jobs(self) -> list[dict[str, Any]]:
        jobs = self.store.read().get("jobs", [])
        if not isinstance(jobs, list) or not all(isinstance(job, dict) for job in jobs):
            return []
        return jobs

    def save_job(self, value: dict[str, Any]) -> dict[str, Any]:
        job = TransferJob.from_mapping(value)
        if not job.name.strip():
            raise ValidationError("Transfer name is required.")
        self._validate_endpoint(job.source)
        self._validate_endpoint(job.destination)
        if job.source == job.destination:
            raise ValidationError("Source and destination must be different.")
        if not 64 <= job.relay_limit_mb <= 65_536:
            raise ValidationError("Remote relay storage limit must be between 64 MB and 65,536 MB.")
        if job.delete and not bool(value.get("confirm_delete", False)):
            raise ValidationError("Confirm mirror deletion before enabling it.")
        if any(option not in SAFE_RSYNC_OPTIONS for option in job.options):
            raise ValidationError("One or more rsync options are not supported.")
        if job.schedule:
            from .scheduler import CronExpression, validate_timezone

            CronExpression(job.schedule)
            validate_timezone(job.timezone)
        state = self.store.read()
        state["jobs"] = [item for item in state.get("jobs", []) if item["id"] != job.id]
        state["jobs"].append(self._job_dict(job))
        self.store.write(state)
        return self._job_dict(job)

    def delete_job(self, job_id: str) -> None:
        state = self.store.read()
        state["jobs"] = [job for job in state.get("jobs", []) if job["id"] != job_id]
        self.store.write(state)

    def run_job(self, job_id: str, *, dry_run: bool = False) -> dict[str, Any]:
        record = self._begin_run(job_id)
        if record is None:
            return self._record_run(job_id, "skipped", "A previous run is still active.")
        return self._execute_run(job_id, dry_run, record)

    def start_job(self, job_id: str, *, dry_run: bool = False) -> dict[str, Any]:
        record = self._begin_run(job_id)
        if record is None:
            return self._record_run(job_id, "skipped", "A previous run is still active.")
        self._executor.submit(self._execute_run, job_id, dry_run, record)
        return record

    def _begin_run(self, job_id: str) -> dict[str, Any] | None:
        with self._active_lock:
            if job_id in self._active:
                return None
            self._active.add(job_id)
        started = datetime.now(UTC).isoformat()
        record = self._record_run(job_id, "running", "Transfer started.", started_at=started)
        return record

    def _execute_run(self, job_id: str, dry_run: bool, record: dict[str, Any]) -> dict[str, Any]:
        started = record["started_at"]
        try:
            job = self._job(job_id)
            results = self._execute_job(
                job,
                dry_run=dry_run,
                timeout=None,
                progress=lambda message: self._update_run_message(record["id"], message),
            )
            failed = next((result for result in results if result.returncode != 0), None)
            if failed is not None:
                raise TransferError(
                    self._safe_output(failed.stderr or failed.stdout)[-1500:] or "rsync failed"
                )
            preview = None
            if dry_run:
                preview = "\n".join(self._safe_output(result.stdout + result.stderr) for result in results)[
                    -5000:
                ]
            return self._finish_run(
                record["id"],
                job_id,
                "success",
                "Preview completed." if dry_run else "Transfer completed.",
                started,
                preview=preview,
            )
        except AppError as err:
            return self._finish_run(record["id"], job_id, "failed", str(err), started)
        except Exception:
            LOGGER.exception("Unexpected transfer failure for job %s", job_id)
            return self._finish_run(
                record["id"],
                job_id,
                "failed",
                "Transfer failed unexpectedly. Check the app log for details.",
                started,
            )
        finally:
            with self._active_lock:
                self._active.discard(job_id)

    def _execute_job(
        self,
        job: TransferJob,
        *,
        dry_run: bool,
        timeout: float | None,
        progress: Callable[[str], None] | None = None,
    ) -> list[subprocess.CompletedProcess[str]]:
        options = list(job.options)
        if job.delete:
            options.append("--delete-delay")
        source, destination = job.source, job.destination
        if source.kind == "remote" and destination.kind == "remote":
            with self._relay_lock:
                return self._execute_relay(
                    source,
                    destination,
                    options,
                    relay_limit_mb=job.relay_limit_mb,
                    dry_run=dry_run,
                    timeout=timeout,
                    progress=progress,
                )
        if dry_run:
            options.append("--dry-run")
        if progress:
            options.append("--info=progress2")
        if progress:
            progress("Transferring files with rsync…")
        command = self._rsync_between(
            source,
            destination,
            options,
            source_remote=self._remote(source.remote_id or "") if source.kind == "remote" else None,
            destination_remote=self._remote(destination.remote_id or "")
            if destination.kind == "remote"
            else None,
        )
        return [self._run(command, timeout=timeout, check=False, progress=progress)]

    def _execute_relay(
        self,
        source: Endpoint,
        destination: Endpoint,
        options: list[str],
        *,
        relay_limit_mb: int,
        dry_run: bool,
        timeout: float | None,
        progress: Callable[[str], None] | None,
    ) -> list[subprocess.CompletedProcess[str]]:
        if progress:
            progress("Checking remote transfer size and available app storage…")
        with tempfile.TemporaryDirectory(prefix="relay-", dir=self.store.data_dir) as staging:
            stage_path = str(Path(staging) / "payload")
            stage = Endpoint("local", stage_path + ("/" if source.path.endswith("/") else ""))
            # Verbose rsync modes emit one line per file even during --dry-run. They
            # add no value to the size estimate and can otherwise fill captured stdout.
            sizing_options = [option for option in options if option not in {"-v", "--itemize-changes"}]
            preflight = self._rsync_between(
                source,
                stage,
                [*sizing_options, "--dry-run", "--stats"],
                source_remote=self._remote(source.remote_id or ""),
            )
            sizing = self._run(preflight, timeout=90, check=False)
            if sizing.returncode != 0:
                raise TransferError(
                    self._safe_output(sizing.stderr or sizing.stdout)[-1500:] or "Remote size preview failed."
                )
            stats = sizing.stdout + sizing.stderr
            total_size = self._total_size(stats)
            file_count = self._file_count(stats)
            if total_size is None or file_count is None:
                raise TransferError(
                    "Could not estimate remote transfer size safely. "
                    "Check the remote rsync version and available storage."
                )
            usage = shutil.disk_usage(self.store.data_dir)
            inode_stats = os.statvfs(self.store.data_dir)
            reserve_bytes = 512 * 1024 * 1024
            reserve_inodes = 1024
            relay_limit = relay_limit_mb * 1024 * 1024
            if total_size > relay_limit:
                raise TransferError(
                    f"The source needs about {total_size // (1024 * 1024)} MB, above this transfer's "
                    f"{relay_limit_mb} MB relay storage limit."
                )
            if min(relay_limit, total_size) + reserve_bytes > usage.free:
                available_mb = max(0, (usage.free - reserve_bytes) // (1024 * 1024))
                raise TransferError(
                    f"The configured {relay_limit_mb} MB relay limit needs reserved space in app storage; "
                    f"about {available_mb} MB is currently available."
                )
            if file_count + reserve_inodes > inode_stats.f_favail:
                raise TransferError(
                    f"This remote relay needs about {file_count} files, but app storage does not have "
                    "enough free file entries."
                )
            if progress:
                options.append("--info=progress2")
            destination_options = [*options, "--dry-run"] if dry_run else options
            commands = [
                self._rsync_between(
                    source, stage, options, source_remote=self._remote(source.remote_id or "")
                ),
                self._rsync_between(
                    stage,
                    destination,
                    destination_options,
                    destination_remote=self._remote(destination.remote_id or ""),
                ),
            ]
            results: list[subprocess.CompletedProcess[str]] = []
            for index, command in enumerate(commands):
                if progress:
                    progress(
                        "Copying source to temporary Home Assistant storage…"
                        if index == 0
                        else "Copying staged data to the remote destination…"
                    )
                if index == 0:
                    result = self._run(
                        command,
                        check=False,
                        progress=progress,
                        staging=Path(staging),
                        max_bytes=min(relay_limit, max(0, usage.free - reserve_bytes)),
                        max_files=max(0, inode_stats.f_favail - reserve_inodes),
                        timeout=timeout,
                    )
                else:
                    result = self._run(command, timeout=timeout, check=False, progress=progress)
                results.append(result)
                if result.returncode != 0:
                    break
            return results

    def _update_run_message(self, run_id: str, message: str) -> None:
        def update(state: dict[str, Any]) -> None:
            for record in state.get("runs", []):
                if record.get("id") == run_id and record.get("status") == "running":
                    record["message"] = message
                    return

        self.store.update(update)

    def _rsync_between(
        self,
        source: Endpoint,
        destination: Endpoint,
        options: list[str],
        *,
        source_remote: Remote | None = None,
        destination_remote: Remote | None = None,
    ) -> list[str]:
        if source.kind == "local":
            source_arg = self._local_endpoint_path(source)
        else:
            assert source_remote is not None
            source_arg = self._remote_spec(source_remote, source.path)
        if destination.kind == "local":
            destination_arg = self._local_endpoint_path(destination)
        else:
            assert destination_remote is not None
            destination_arg = self._remote_spec(destination_remote, destination.path)
        remote = source_remote or destination_remote
        if remote is None:
            return ["rsync", *options, source_arg, destination_arg]
        return ["rsync", *options, "-e", self._ssh_rsh(remote), source_arg, destination_arg]

    def _local_endpoint_path(self, endpoint: Endpoint) -> str:
        candidate = Path(endpoint.path)
        try:
            candidate.resolve(strict=False).relative_to(self.store.data_dir.resolve())
            return str(candidate) + ("/" if endpoint.path.endswith("/") else "")
        except ValueError:
            return self._local_path_for_endpoint(endpoint)

    def _validate_endpoint(self, endpoint: Endpoint) -> None:
        if endpoint.kind == "local":
            self._local_path_for_endpoint(endpoint)
            return
        self._remote(endpoint.remote_id or "")
        if endpoint.path.startswith("-") or "\x00" in endpoint.path or "\n" in endpoint.path:
            raise ValidationError("Remote paths cannot begin with a dash or contain line breaks.")

    def _local_path_for_endpoint(self, endpoint: Endpoint) -> str:
        if not endpoint.root_id:
            raise ValidationError("Choose an allowed local folder.")
        candidate = self._local_path(endpoint.root_id, endpoint.path)
        return str(candidate) + ("/" if endpoint.path.endswith("/") else "")

    def _local_path(self, root_id: str, supplied: str) -> Path:
        root = self.roots.get(root_id)
        if root is None:
            raise NotFoundError("Path root not found.")
        requested = Path(supplied)
        candidate = requested if requested.is_absolute() else root.path / requested
        try:
            resolved_root = root.path.resolve(strict=True)
            resolved = candidate.resolve(strict=False)
            resolved.relative_to(resolved_root)
        except (OSError, ValueError) as err:
            raise ValidationError("Path is outside the selected folder or is not accessible.") from err
        return resolved

    def _remote(self, remote_id: str, *, require_host_key: bool = True) -> Remote:
        for remote in self._remotes():
            if remote.id == remote_id:
                if require_host_key and not remote.host_key:
                    raise ValidationError(f"Confirm the SSH host key for {remote.name} first.")
                return remote
        raise NotFoundError("Remote not found.")

    def _remotes(self) -> list[Remote]:
        return [Remote.from_mapping(item) for item in self.store.read().get("remotes", [])]

    def _job(self, job_id: str) -> TransferJob:
        for item in self.store.read().get("jobs", []):
            if item.get("id") == job_id:
                return TransferJob.from_mapping(item)
        raise NotFoundError("Transfer not found.")

    def _ssh_rsh(self, remote: Remote) -> str:
        settings = self._ssh_options(remote)
        return "ssh " + " ".join(shlex.quote(part) for part in settings)

    def _ssh_options(self, remote: Remote) -> list[str]:
        options = [
            "-p",
            str(remote.port),
            "-i",
            str(self.store.private_key_path(remote.key_id)),
            "-o",
            "BatchMode=yes",
            "-o",
            "IdentitiesOnly=yes",
            "-o",
            "StrictHostKeyChecking=yes",
            "-o",
            f"UserKnownHostsFile={self._known_hosts_path(remote)}",
            "-o",
            "ConnectTimeout=10",
            "-o",
            "GlobalKnownHostsFile=/dev/null",
            "-o",
            "UpdateHostKeys=no",
        ]
        if not remote.allow_classical_fallback:
            available = self._run(["ssh", "-Q", "kex"], timeout=5, check=False).stdout.splitlines()
            preferred = [algorithm for algorithm in PQ_KEX.split(",") if algorithm in available]
            if not preferred:
                raise PostQuantumNegotiationError(
                    "This app’s SSH client has no post-quantum key exchange. "
                    "Update the app image before connecting."
                )
            options += ["-o", f"KexAlgorithms={','.join(preferred)}"]
        return options

    def _ssh_command(self, remote: Remote, command: list[str], *, verbose: bool = False) -> list[str]:
        options = self._ssh_options(remote)
        if verbose:
            options.insert(0, "-vv")
        return ["ssh", *options, f"{remote.username}@{remote.host}", *command]

    def _known_hosts_path(self, remote: Remote) -> Path:
        return self.store.keys_dir / f"{remote.key_id}.known_hosts"

    def _remote_spec(self, remote: Remote, path: str) -> str:
        if path.startswith("-") or "\n" in path or "\x00" in path:
            raise ValidationError("Remote path is invalid.")
        # Rsync uses a colon to delimit the host. The remote shell handles the quoted path.
        return f"{remote.username}@{remote.host}:{shlex.quote(path)}"

    def _derive_public_key(self, key_path: Path) -> str:
        result = self._run(["ssh-keygen", "-y", "-f", str(key_path)], timeout=10, check=False, input_text="")
        if result.returncode != 0:
            key_path.unlink(missing_ok=True)
            raise ValidationError(
                "Private key is encrypted or invalid. Paste an unencrypted OpenSSH-compatible key."
            )
        return result.stdout.strip()

    @staticmethod
    def _fingerprint(known_host_line: str) -> str:
        parts = known_host_line.split()
        if len(parts) < 3:
            raise ValidationError("SSH host key candidate is malformed.")
        try:
            key_bytes = base64.b64decode(parts[2], validate=True)
        except ValueError as err:
            raise ValidationError("SSH host key candidate is malformed.") from err
        digest = base64.b64encode(hashlib.sha256(key_bytes).digest()).decode().rstrip("=")
        return f"SHA256:{digest}"

    @staticmethod
    def _negotiated_kex(stderr: str) -> str | None:
        match = re.search(r"kex: algorithm: ([^\s]+)", stderr)
        return match.group(1) if match else None

    @staticmethod
    def _is_pq(kex: str | None) -> bool:
        return bool(kex and (kex.startswith("mlkem") or kex.startswith("sntrup")))

    @staticmethod
    def _total_size(output: str) -> int | None:
        match = re.search(r"^Total file size:\s*([0-9,]+) bytes$", output, re.MULTILINE)
        return int(match.group(1).replace(",", "")) if match else None

    @staticmethod
    def _file_count(output: str) -> int | None:
        match = re.search(r"^Number of files:\s*([0-9,]+)", output, re.MULTILINE)
        return int(match.group(1).replace(",", "")) if match else None

    @staticmethod
    def _safe_output(value: str) -> str:
        return "\n".join(line for line in value.splitlines() if "PRIVATE KEY" not in line)[:6000]

    @staticmethod
    def _run(
        args: list[str],
        *,
        timeout: float | None = 30,
        check: bool = True,
        input_text: str | None = None,
        progress: Callable[[str], None] | None = None,
        staging: Path | None = None,
        max_bytes: int | None = None,
        max_files: int | None = None,
    ) -> subprocess.CompletedProcess[str]:
        if progress is not None:
            return AppService._run_streaming(
                args,
                timeout=timeout,
                check=check,
                progress=progress,
                staging=staging,
                max_bytes=max_bytes,
                max_files=max_files,
            )
        try:
            result = subprocess.run(
                args,
                text=True,
                input=input_text,
                capture_output=True,
                timeout=timeout,
                check=False,
                env={**os.environ, "LC_ALL": "C"},
            )
        except (OSError, subprocess.TimeoutExpired) as err:
            if check:
                raise TransferError("Command could not be completed. Check the app log for details.") from err
            return subprocess.CompletedProcess(args, 127, "", "command failed")
        if check and result.returncode != 0:
            raise TransferError("Command failed. Check the connection and permissions.")
        return result

    @staticmethod
    def _run_streaming(
        args: list[str],
        *,
        timeout: float | None,
        check: bool,
        progress: Callable[[str], None],
        staging: Path | None,
        max_bytes: int | None,
        max_files: int | None,
    ) -> subprocess.CompletedProcess[str]:
        """Stream rsync progress and enforce an app-level relay staging ceiling."""
        try:
            process = subprocess.Popen(
                args,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                env={**os.environ, "LC_ALL": "C"},
                start_new_session=True,
                bufsize=0,
            )
        except OSError as err:
            if check:
                raise TransferError("Command could not be completed. Check the app log for details.") from err
            return subprocess.CompletedProcess(args, 127, "", "command failed")

        assert process.stdout is not None
        selector = selectors.DefaultSelector()
        selector.register(process.stdout, selectors.EVENT_READ)
        output = bytearray()
        pending = bytearray()
        last_percent = ""
        last_usage_check = 0.0
        started = time.monotonic()
        failure: str | None = None
        try:
            while selector.get_map() or process.poll() is None:
                now = time.monotonic()
                if timeout is not None and now - started > timeout:
                    failure = "Transfer timed out."
                    break
                if staging is not None and max_bytes is not None and now - last_usage_check >= 0.05:
                    last_usage_check = now
                    used_bytes, used_files = AppService._staging_usage(staging)
                    if used_bytes > max_bytes:
                        failure = (
                            "Remote relay reached its configured temporary storage limit and was stopped."
                        )
                        break
                    if max_files is not None and used_files > max_files:
                        failure = "Remote relay reached its configured temporary file limit and was stopped."
                        break
                for key, _ in selector.select(timeout=0.15):
                    chunk = os.read(key.fd, 8192)
                    if not chunk:
                        selector.unregister(key.fileobj)
                        continue
                    output.extend(chunk)
                    if len(output) > 8192:
                        del output[:-8192]
                    pending.extend(chunk)
                    lines = re.split(rb"[\r\n]", pending)
                    pending = bytearray(lines.pop())
                    for line in lines:
                        match = re.search(rb"\b(\d{1,3})%", line)
                        if match:
                            percent = match.group(1).decode("ascii", errors="ignore")
                            if percent != last_percent:
                                last_percent = percent
                                progress(f"Transferring files with rsync… {percent}%")
                if process.poll() is not None and not selector.get_map():
                    break
        except BaseException:
            AppService._terminate_process_group(process)
            raise
        finally:
            selector.close()
        if failure is not None:
            AppService._terminate_process_group(process)
            message = failure
            if check:
                raise TransferError(message)
            return subprocess.CompletedProcess(args, 124, "", message)
        returncode = process.wait()
        result = subprocess.CompletedProcess(args, returncode, output.decode(errors="replace"), "")
        if check and returncode != 0:
            raise TransferError("Command failed. Check the connection and permissions.")
        return result

    @staticmethod
    def _terminate_process_group(process: subprocess.Popen[bytes]) -> None:
        if process.poll() is not None:
            return
        try:
            os.killpg(process.pid, signal.SIGTERM)
            process.wait(timeout=2)
        except ProcessLookupError:
            process.wait()
        except subprocess.TimeoutExpired:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            process.wait()

    @staticmethod
    def _staging_usage(path: Path) -> tuple[int, int]:
        total_bytes = 0
        file_count = 0
        for directory, dirnames, filenames in os.walk(path, followlinks=False):
            for entry_name in (*dirnames, *filenames):
                candidate = Path(directory) / entry_name
                try:
                    metadata = candidate.lstat()
                except OSError:
                    continue
                file_count += 1
                allocated_bytes = getattr(metadata, "st_blocks", 0) * 512
                total_bytes += max(metadata.st_size, allocated_bytes)
        return total_bytes, file_count

    def _record_run(
        self, job_id: str, status: str, message: str, *, started_at: str | None = None
    ) -> dict[str, Any]:
        record = {
            "id": new_id(),
            "job_id": job_id,
            "started_at": started_at or datetime.now(UTC).isoformat(),
            "finished_at": None,
            "status": status,
            "message": message,
        }

        def append(state: dict[str, Any]) -> None:
            state.setdefault("runs", []).append(record)
            state["runs"] = state["runs"][-200:]

        self.store.update(append)
        return record

    def _finish_run(
        self,
        run_id: str,
        job_id: str,
        status: str,
        message: str,
        started_at: str,
        *,
        preview: str | None = None,
    ) -> dict[str, Any]:
        def finish(state: dict[str, Any]) -> None:
            for record in state.get("runs", []):
                if record.get("id") == run_id:
                    record.update(status=status, message=message, finished_at=datetime.now(UTC).isoformat())
                    if preview is not None:
                        record["preview"] = preview
                    return

        self.store.update(finish)
        return {
            "id": run_id,
            "job_id": job_id,
            "started_at": started_at,
            "status": status,
            "message": message,
        }

    @staticmethod
    def _job_dict(job: TransferJob) -> dict[str, Any]:
        return {
            "id": job.id,
            "name": job.name,
            "source": {
                "kind": job.source.kind,
                "path": job.source.path,
                "remote_id": job.source.remote_id,
                "root_id": job.source.root_id,
            },
            "destination": {
                "kind": job.destination.kind,
                "path": job.destination.path,
                "remote_id": job.destination.remote_id,
                "root_id": job.destination.root_id,
            },
            "options": list(job.options),
            "delete": job.delete,
            "schedule": job.schedule,
            "timezone": job.timezone,
            "enabled": job.enabled,
            "relay_limit_mb": job.relay_limit_mb,
        }

    @staticmethod
    def _remote_dict(remote: Remote) -> dict[str, Any]:
        return {
            "id": remote.id,
            "name": remote.name,
            "host": remote.host,
            "port": remote.port,
            "username": remote.username,
            "key_id": remote.key_id,
            "host_key": remote.host_key,
            "allow_classical_fallback": remote.allow_classical_fallback,
        }

    @staticmethod
    def _public_remote(remote: Remote) -> dict[str, Any]:
        return {
            "id": remote.id,
            "name": remote.name,
            "host": remote.host,
            "port": remote.port,
            "username": remote.username,
            "host_key": remote.host_key,
            "allow_classical_fallback": remote.allow_classical_fallback,
        }

    @staticmethod
    def _job_uses_remote(value: dict[str, Any], remote_id: str) -> bool:
        return any(
            endpoint.get("remote_id") == remote_id
            for endpoint in (value.get("source", {}), value.get("destination", {}))
        )

    @staticmethod
    def _required(value: dict[str, Any], key: str) -> str:
        result = str(value.get(key, "")).strip()
        if not result:
            raise ValidationError(f"{key.replace('_', ' ').capitalize()} is required.")
        return result

    @staticmethod
    def _validate_host(host: str) -> None:
        if not HOST_RE.fullmatch(host) or host.startswith("-"):
            raise ValidationError("Use a hostname or IP address without SSH command options.")

    @staticmethod
    def _port(value: Any) -> int:
        try:
            port = int(value)
        except (TypeError, ValueError) as err:
            raise ValidationError("Port must be a number from 1 to 65535.") from err
        if not 1 <= port <= 65535:
            raise ValidationError("Port must be a number from 1 to 65535.")
        return port
