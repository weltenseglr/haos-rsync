from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
import urllib.request
from datetime import datetime
from http.server import ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

from rsync.app.__main__ import _configured_roots, _migrate_legacy_options
from rsync.app.models import (
    Endpoint,
    HostKeyMismatchError,
    NotFoundError,
    PostQuantumNegotiationError,
    Remote,
    Root,
    TransferError,
    TransferJob,
    ValidationError,
)
from rsync.app.scheduler import CronExpression, upcoming_runs, validate_timezone
from rsync.app.services import AppService
from rsync.app.storage import Store
from rsync.app.web import IngressServer, make_handler


@pytest.fixture
def service(tmp_path: Path) -> AppService:
    data = tmp_path / "data"
    root_path = tmp_path / "root"
    root_path.mkdir()
    store = Store(data)
    remote = Remote("remote-a", "NAS", "nas.example", 22, "backup", "key-a", "SHA256:pin")
    other = Remote("remote-b", "Offsite", "offsite.example", 2222, "sync", "key-b", "SHA256:pin2")
    store.save_private_key("key-a", "PRIVATE-A\n")
    store.save_private_key("key-b", "PRIVATE-B\n")
    store.write(
        {"remotes": [AppService._remote_dict(remote), AppService._remote_dict(other)], "jobs": [], "runs": []}
    )
    app = AppService(store, [Root("root", "Files", root_path)])
    app._ssh_options = lambda selected: ["-i", str(store.private_key_path(selected.key_id))]  # type: ignore[method-assign]
    return app


def test_store_permissions_and_restart_cleanup(tmp_path: Path) -> None:
    data = tmp_path / "data"
    data.mkdir(mode=0o777)
    stale = data / "relay-interrupted"
    stale.mkdir()
    (stale / "payload").write_text("partial")
    store = Store(data)
    key = store.save_private_key("one", "secret")

    assert not stale.exists()
    assert data.stat().st_mode & 0o777 == 0o700
    assert store.keys_dir.stat().st_mode & 0o777 == 0o700
    assert store.path.stat().st_mode & 0o777 == 0o600
    assert key.stat().st_mode & 0o777 == 0o600


def test_local_path_rejects_traversal_and_symlink_escape(service: AppService, tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    (service.roots["root"].path / "escape").symlink_to(outside, target_is_directory=True)

    with pytest.raises(ValidationError):
        service._local_path("root", "../outside")
    with pytest.raises(ValidationError):
        service._local_path("root", "escape/secret")
    assert all(item["name"] != "escape" for item in service.list_local_paths("root"))


def test_configured_roots_must_stay_inside_mapped_mounts(tmp_path: Path) -> None:
    mapped = tmp_path / "share"
    mapped.mkdir()
    nested = mapped / "usb"
    nested.mkdir()
    private = tmp_path / "data"
    private.mkdir()

    roots = _configured_roots(
        [{"id": "usb", "label": "USB", "path": str(nested)}],
        (mapped,),
    )
    assert roots[0].path == nested
    with pytest.raises(ValueError, match="outside mapped storage"):
        _configured_roots([{"id": "private", "label": "Private", "path": str(private)}], (mapped,))


def test_legacy_config_migration_disables_delete_and_requires_new_host_pin(
    tmp_path: Path,
) -> None:
    store = Store(tmp_path / "data")
    root_path = tmp_path / "root"
    root_path.mkdir()
    legacy_key = tmp_path / "legacy.key"
    legacy_key.write_text("LEGACY PRIVATE KEY\n")

    _migrate_legacy_options(
        {
            "remote_host": "legacy.example",
            "remote_port": 22,
            "username": "backup",
            "private_key_file": str(legacy_key),
            "folders": [
                {
                    "local": str(root_path / "source"),
                    "remote": "/backup",
                    "direction": "push",
                    "options": "-a --delete --partial",
                }
            ],
        },
        store,
        [Root("root", "Files", root_path)],
    )
    state = store.read()
    remote = state["remotes"][0]
    job = state["jobs"][0]
    assert remote["host_key"] is None
    assert job["delete"] is False
    assert "--delete" not in job["options"]
    assert job["source"]["kind"] == "local"


def test_bad_unknown_and_changed_host_keys_fail(service: AppService, monkeypatch: pytest.MonkeyPatch) -> None:
    fresh = service.create_remote({"name": "Fresh", "host": "fresh.example", "username": "backup"})
    with pytest.raises(ValidationError, match="Confirm the SSH host key"):
        service.test_remote(fresh["id"])

    service.update_remote("remote-a", {"host_key": "SHA256:pin"})
    monkeypatch.setattr(
        service,
        "_run",
        lambda args, **kwargs: subprocess.CompletedProcess(
            args, 255, "", "REMOTE HOST IDENTIFICATION HAS CHANGED"
        ),
    )
    with pytest.raises(HostKeyMismatchError, match="host key changed"):
        service.test_remote("remote-a")


@pytest.mark.parametrize(
    ("source", "destination", "expected_source", "expected_destination"),
    [
        (Endpoint("local", ".", root_id="root"), Endpoint("local", "backup", root_id="root"), "root", "root"),
        (
            Endpoint("local", ".", root_id="root"),
            Endpoint("remote", "/target", remote_id="remote-a"),
            "root",
            "nas.example",
        ),
        (
            Endpoint("remote", "/source", remote_id="remote-a"),
            Endpoint("local", ".", root_id="root"),
            "nas.example",
            "root",
        ),
        (
            Endpoint("remote", "/source", remote_id="remote-a"),
            Endpoint("remote", "/target", remote_id="remote-b"),
            "nas.example",
            "offsite.example",
        ),
    ],
)
def test_all_transfer_modes_build_separate_safe_arguments(
    service: AppService,
    source: Endpoint,
    destination: Endpoint,
    expected_source: str,
    expected_destination: str,
) -> None:
    command = service._rsync_between(
        source,
        destination,
        ["-a"],
        source_remote=service._remote(source.remote_id) if source.kind == "remote" else None,
        destination_remote=service._remote(destination.remote_id) if destination.kind == "remote" else None,
    )

    joined = " ".join(command)
    assert expected_source in joined
    assert expected_destination in joined
    assert "-e" in command if source.kind == "remote" or destination.kind == "remote" else "-e" not in command
    assert isinstance(command, list)


def test_delete_requires_explicit_confirmation(service: AppService) -> None:
    transfer = {
        "name": "mirror",
        "source": {"kind": "local", "root_id": "root", "path": "."},
        "destination": {"kind": "local", "root_id": "root", "path": "backup"},
        "delete": True,
    }
    with pytest.raises(ValidationError, match="Confirm mirror deletion"):
        service.save_job(transfer)

    transfer["confirm_delete"] = True
    assert service.save_job(transfer)["delete"] is True


def test_cron_validation_timezone_preview_and_schedule_persistence(service: AppService) -> None:
    assert CronExpression("0 2 * * *").matches(datetime(2026, 12, 24, 2, 0))
    assert len(upcoming_runs("0 2 * * *", "Europe/Berlin", count=3)) == 3
    with pytest.raises(ValidationError):
        CronExpression("61 * * * *")
    for timezone in ("", "/etc/passwd"):
        with pytest.raises(ValidationError, match="valid timezone"):
            validate_timezone(timezone)
    with pytest.raises(ValidationError, match="valid timezone"):
        upcoming_runs("0 2 * * *", "")
    assert 7 in CronExpression("0 0 5/2 * *").fields[2]
    assert 6 not in CronExpression("0 0 5/2 * *").fields[2]
    assert CronExpression("0 0 */2 * 1").matches(datetime(2024, 1, 8, 0, 0))

    job = service.save_job(
        {
            "name": "nightly",
            "source": {"kind": "local", "root_id": "root", "path": "."},
            "destination": {"kind": "remote", "remote_id": "remote-a", "path": "/backup"},
            "schedule": "0 2 * * *",
            "timezone": "Europe/Berlin",
        }
    )
    reloaded_service = AppService(Store(service.store.data_dir), list(service.roots.values()))
    loaded = reloaded_service._job(job["id"])
    assert loaded.schedule == "0 2 * * *"
    assert loaded.timezone == "Europe/Berlin"


def test_home_assistant_tz_environment_is_the_default(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("TZ", "Europe/Berlin")
    app = AppService(Store(tmp_path / "data"), [])
    assert app.timezone == os.environ["TZ"]


def test_key_export_is_per_remote_and_state_never_contains_private_key(service: AppService) -> None:
    assert service.export_private_key("remote-a") == "PRIVATE-A\n"
    assert service.export_private_key("remote-b") == "PRIVATE-B\n"
    encoded = json.dumps(service.store.read())
    assert "PRIVATE-A" not in encoded
    assert "PRIVATE-B" not in encoded
    assert all("private_key" not in remote for remote in service.list_remotes())
    with pytest.raises(NotFoundError):
        service.export_private_key("missing")


def test_generated_keys_are_unique_and_rotation_keeps_old_key_until_verified(
    service: AppService, monkeypatch: pytest.MonkeyPatch
) -> None:
    first = service.create_remote({"name": "Generated one", "host": "one.example", "username": "backup"})
    second = service.create_remote({"name": "Generated two", "host": "two.example", "username": "backup"})
    first_remote = next(item for item in service._remotes() if item.id == first["id"])
    second_remote = next(item for item in service._remotes() if item.id == second["id"])
    assert first["public_key"].startswith("ssh-ed25519 ")
    assert first_remote.key_id != second_remote.key_id
    old_key = service.store.private_key_path(first_remote.key_id)
    old_key_contents = old_key.read_text()

    service.update_remote(first_remote.id, {"host_key": "SHA256:already-confirmed"})
    first_remote = next(item for item in service._remotes() if item.id == first_remote.id)
    service._known_hosts_path(first_remote).write_text("one.example ssh-ed25519 YWJj\n")
    pending = service.begin_key_rotation(first_remote.id)
    assert old_key.exists()
    assert pending["public_key"] != first["public_key"]

    monkeypatch.setattr(
        service,
        "_run",
        lambda args, **kwargs: subprocess.CompletedProcess(
            args, 0, "", "debug1: kex: algorithm: mlkem768x25519-sha256\n"
        ),
    )
    service.finish_key_rotation(first_remote.id)
    current = next(item for item in service._remotes() if item.id == first_remote.id)
    assert current.key_id != first_remote.key_id
    assert not old_key.exists()
    assert service.store.private_key_path(current.key_id).read_text() != old_key_contents


def test_existing_private_key_import_derives_public_half_and_bad_key_is_removed(
    service: AppService, tmp_path: Path
) -> None:
    key_path = tmp_path / "existing"
    subprocess.run(
        ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key_path)],
        check=True,
        capture_output=True,
    )
    imported = service.create_remote(
        {
            "name": "Imported key",
            "host": "imported.example",
            "username": "backup",
            "private_key": key_path.read_text(),
        }
    )
    remote = next(item for item in service._remotes() if item.id == imported["id"])
    assert imported["public_key"] == key_path.with_suffix(".pub").read_text().strip()
    assert service.export_private_key(remote.id).strip() == key_path.read_text().strip()

    with pytest.raises(ValidationError, match="invalid"):
        service.create_remote(
            {
                "name": "Bad key",
                "host": "bad.example",
                "username": "backup",
                "private_key": (
                    "-----BEGIN OPENSSH PRIVATE KEY-----\ninvalid\n-----END OPENSSH PRIVATE KEY-----"
                ),
            }
        )


def test_host_key_fingerprint_pinning_and_pq_default(
    service: AppService, monkeypatch: pytest.MonkeyPatch
) -> None:
    host_key = "nas.example ssh-ed25519 YWJj"
    fingerprint = service._fingerprint(host_key)
    pinned = service.confirm_host_key("remote-a", host_key, fingerprint)
    assert pinned["host_key"] == fingerprint

    def fake_run(args: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(
            args, 0, "", "debug1: kex: algorithm: sntrup761x25519-sha512@openssh.com\n"
        )

    monkeypatch.setattr(service, "_run", fake_run)
    assert service.test_remote("remote-a")["post_quantum"] is True

    service.update_remote("remote-a", {"allow_classical_fallback": True})
    monkeypatch.setattr(
        service,
        "_run",
        lambda args, **kwargs: subprocess.CompletedProcess(
            args, 0, "", "debug1: kex: algorithm: curve25519-sha256\n"
        ),
    )
    assert service.test_remote("remote-a")["post_quantum"] is False
    service.update_remote("remote-a", {"allow_classical_fallback": False})
    with pytest.raises(PostQuantumNegotiationError, match="classical"):
        service.test_remote("remote-a")


def test_local_rsync_preview_and_transfer(service: AppService) -> None:
    source = service.roots["root"].path / "source"
    destination = service.roots["root"].path / "destination"
    source.mkdir()
    destination.mkdir()
    (source / "payload.txt").write_text("payload")
    (destination / "stale.txt").write_text("remove only in mirror mode")
    job = TransferJob(
        "local-job",
        "local",
        Endpoint("local", "source/", root_id="root"),
        Endpoint("local", "destination/", root_id="root"),
    )

    preview = service._execute_job(job, dry_run=True, timeout=5)
    assert preview[0].returncode == 0
    assert not (destination / "payload.txt").exists()
    result = service._execute_job(job, dry_run=False, timeout=5)
    assert result[0].returncode == 0
    assert (destination / "payload.txt").read_text() == "payload"
    assert (destination / "stale.txt").exists()

    mirrored = service.save_job(
        {
            "name": "mirror",
            "source": {"kind": "local", "root_id": "root", "path": "source/"},
            "destination": {"kind": "local", "root_id": "root", "path": "destination/"},
            "delete": True,
            "confirm_delete": True,
        }
    )
    assert service.run_job(mirrored["id"])["status"] == "success"
    assert not (destination / "stale.txt").exists()


def test_dry_run_output_is_saved_for_later_viewing(
    service: AppService, monkeypatch: pytest.MonkeyPatch
) -> None:
    job = service.save_job(
        {
            "name": "preview",
            "source": {"kind": "local", "root_id": "root", "path": "."},
            "destination": {"kind": "remote", "remote_id": "remote-a", "path": "/dest"},
        }
    )
    commands: list[list[str]] = []

    def fake_run(args: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        commands.append(args)
        return subprocess.CompletedProcess(args, 0, "file would be copied\n", "")

    monkeypatch.setattr(service, "_run", fake_run)
    result = service.run_job(job["id"], dry_run=True)
    stored = next(item for item in service.store.read()["runs"] if item["id"] == result["id"])

    assert result["status"] == "success"
    assert "--dry-run" in commands[0]
    assert "--info=progress2" in commands[0]
    assert stored["preview"] == "file would be copied"


def test_remote_relay_quota_failure_cleans_temporary_storage(
    service: AppService, monkeypatch: pytest.MonkeyPatch
) -> None:
    job = TransferJob(
        "job",
        "relay",
        Endpoint("remote", "/source", remote_id="remote-a"),
        Endpoint("remote", "/target", remote_id="remote-b"),
        relay_limit_mb=64,
    )
    calls = 0

    def fake_run(args: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        nonlocal calls
        calls += 1
        return subprocess.CompletedProcess(
            args, 0, "Number of files: 1\nTotal file size: 70000000 bytes\n", ""
        )

    monkeypatch.setattr(service, "_run", fake_run)
    with pytest.raises(TransferError, match="relay storage limit"):
        service._execute_job(job, dry_run=False, timeout=1)
    assert calls == 1
    assert not list(service.store.data_dir.glob("relay-*"))


def test_relay_stage_failure_cleans_temporary_storage(
    service: AppService, monkeypatch: pytest.MonkeyPatch
) -> None:
    job = TransferJob(
        "job",
        "relay",
        Endpoint("remote", "/source", remote_id="remote-a"),
        Endpoint("remote", "/target", remote_id="remote-b"),
    )
    calls = 0

    def fake_run(args: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        nonlocal calls
        calls += 1
        if calls == 1:
            return subprocess.CompletedProcess(args, 0, "Number of files: 1\nTotal file size: 10 bytes\n", "")
        return subprocess.CompletedProcess(args, 23, "", "remote denied write")

    monkeypatch.setattr(service, "_run", fake_run)
    results = service._execute_job(job, dry_run=False, timeout=1)

    assert len(results) == 1
    assert results[0].returncode == 23
    assert not list(service.store.data_dir.glob("relay-*"))


def test_remote_relay_uses_each_remote_identity_and_cleans_successful_stage(
    service: AppService, monkeypatch: pytest.MonkeyPatch
) -> None:
    job = TransferJob(
        "job",
        "relay",
        Endpoint("remote", "/source", remote_id="remote-a"),
        Endpoint("remote", "/target", remote_id="remote-b"),
    )
    calls: list[list[str]] = []

    def fake_run(args: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        calls.append(args)
        if len(calls) == 1:
            return subprocess.CompletedProcess(args, 0, "Number of files: 1\nTotal file size: 10 bytes\n", "")
        return subprocess.CompletedProcess(args, 0, "", "")

    monkeypatch.setattr(service, "_run", fake_run)
    progress: list[str] = []
    results = service._execute_job(job, dry_run=False, timeout=1, progress=progress.append)

    assert len(results) == 2
    assert "--info=progress2" in calls[1]
    assert "--info=progress2" in calls[2]
    assert str(service.store.private_key_path("key-a")) in " ".join(calls[1])
    assert str(service.store.private_key_path("key-b")) in " ".join(calls[2])
    assert any("Copying source" in message for message in progress)
    assert not list(service.store.data_dir.glob("relay-*"))


def test_runtime_relay_quota_stops_process(tmp_path: Path) -> None:
    staging = tmp_path / "relay"
    staging.mkdir()
    progress: list[str] = []
    command = [
        sys.executable,
        "-c",
        "from pathlib import Path; import time; Path('"
        + str(staging / "payload")
        + "').write_bytes(b'x' * 3000000); time.sleep(2)",
    ]

    result = AppService._run(
        command,
        timeout=5,
        check=False,
        progress=progress.append,
        staging=staging,
        max_bytes=1_000_000,
        max_files=10,
    )

    assert result.returncode == 124
    assert "storage limit" in result.stderr


def test_streaming_rsync_progress_handles_carriage_return_and_non_utf_output() -> None:
    progress: list[str] = []
    command = [
        sys.executable,
        "-c",
        "import sys; sys.stdout.buffer.write(b'1,024 27% 2.0MB/s\\r\\xff\\n'); sys.stdout.flush()",
    ]
    result = AppService._run(command, timeout=2, check=False, progress=progress.append)

    assert result.returncode == 0
    assert "27%" in progress[-1]


def test_interrupted_run_can_retry_without_overlap(
    service: AppService, monkeypatch: pytest.MonkeyPatch
) -> None:
    job = service.save_job(
        {
            "name": "copy",
            "source": {"kind": "local", "root_id": "root", "path": "."},
            "destination": {"kind": "remote", "remote_id": "remote-a", "path": "/dest"},
        }
    )
    entered = threading.Event()
    release = threading.Event()
    result_code = 1

    def fake_run(args: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        entered.set()
        release.wait(timeout=3)
        return subprocess.CompletedProcess(args, result_code, "", "interrupted")

    monkeypatch.setattr(service, "_run", fake_run)
    futures: list[Any] = []
    original_submit = service._executor.submit

    def submit(*args: Any, **kwargs: Any) -> Any:
        future = original_submit(*args, **kwargs)
        futures.append(future)
        return future

    monkeypatch.setattr(service._executor, "submit", submit)
    first = service.start_job(job["id"])
    assert entered.wait(timeout=2)
    assert service.run_job(job["id"])["status"] == "skipped"
    release.set()
    assert futures[0].result(timeout=2)["status"] == "failed"
    record = next(item for item in service.store.read()["runs"] if item["id"] == first["id"])
    assert record["status"] == "failed"

    result_code = 0
    assert service.run_job(job["id"])["status"] == "success"


def test_private_key_export_http_response_is_not_cached(
    service: AppService, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    monkeypatch.setattr(IngressServer, "verify_request", lambda self, request, address: True)
    server = ThreadingHTTPServer(
        ("127.0.0.1", 0), make_handler(service, Path(__file__).parents[1] / "rsync" / "static")
    )
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        request = urllib.request.Request(
            f"http://127.0.0.1:{server.server_port}/api/remotes/remote-a/export-private-key",
            data=b"{}",
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(request, timeout=2) as response:
            payload = json.loads(response.read())
            assert response.headers["Cache-Control"] == "no-store, private"
            assert response.headers["Content-Disposition"].startswith("attachment")
        assert payload["private_key"] == "PRIVATE-A\n"
        assert "PRIVATE-A" not in caplog.text
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_custom_apparmor_profile_and_mapped_roots_exist() -> None:
    app_dir = Path(__file__).parents[1] / "rsync"
    profile = (app_dir / "apparmor.txt").read_text()
    config = (app_dir / "config.yaml").read_text()
    assert "profile rsync" in profile
    for root in (
        "/run.sh rix",
        "/app/ r",
        "/app/** r",
        "/init rix",
        "/package/** rix",
        "/data/**",
        "/data/ rw",
        "/ssl/**",
        "/ssl/ r",
        "/config/**",
        "/config/ rw",
        "/share/**",
        "/share/ rw",
        "/backup/**",
        "/backup/ rw",
        "/media/**",
        "/media/ rw",
    ):
        assert root in profile
    assert "ingress: true" in config
    assert "ingress_port: 8099" in config
