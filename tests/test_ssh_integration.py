from __future__ import annotations

import getpass
import shutil
import socket
import subprocess
import time
from collections.abc import Iterator
from pathlib import Path

import pytest

from rsync.app.models import Endpoint, Root, TransferJob
from rsync.app.services import AppService
from rsync.app.storage import Store


def _free_port() -> int:
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        return int(listener.getsockname()[1])


def _start_ssh_server(directory: Path) -> tuple[subprocess.Popen[bytes], int, Path]:
    sshd = shutil.which("sshd")
    if sshd is None or shutil.which("rsync") is None:
        pytest.skip("The local SSH integration test needs OpenSSH server and rsync installed.")
    directory.mkdir()
    host_key = directory / "host-key"
    authorized_keys = directory / "authorized_keys"
    authorized_keys.touch(mode=0o600)
    subprocess.run(
        ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(host_key)],
        check=True,
        capture_output=True,
    )
    port = _free_port()
    config = directory / "sshd_config"
    config.write_text(
        "\n".join(
            [
                f"Port {port}",
                "ListenAddress 127.0.0.1",
                f"HostKey {host_key}",
                f"PidFile {directory / 'sshd.pid'}",
                f"AuthorizedKeysFile {authorized_keys}",
                f"AllowUsers {getpass.getuser()}",
                "StrictModes no",
                "UsePAM no",
                "PasswordAuthentication no",
                "KbdInteractiveAuthentication no",
                "PubkeyAuthentication yes",
                "AllowTcpForwarding no",
                "X11Forwarding no",
                "LogLevel ERROR",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    process = subprocess.Popen(
        [sshd, "-D", "-e", "-f", str(config)],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        start_new_session=True,
    )
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        if process.poll() is not None:
            detail = process.stderr.read().decode(errors="replace") if process.stderr else ""
            pytest.fail(f"Local sshd exited before becoming ready: {detail}")
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.1):
                return process, port, authorized_keys
        except OSError:
            time.sleep(0.05)
    process.terminate()
    process.wait(timeout=2)
    pytest.fail("Local sshd did not start listening.")


@pytest.fixture
def ssh_servers(tmp_path: Path) -> Iterator[list[tuple[subprocess.Popen[bytes], int, Path]]]:
    servers = [_start_ssh_server(tmp_path / "remote-a"), _start_ssh_server(tmp_path / "remote-b")]
    try:
        yield servers
    finally:
        for process, _, _ in servers:
            process.terminate()
        for process, _, _ in servers:
            process.wait(timeout=3)


def test_real_ssh_local_remote_and_remote_relay_modes(
    tmp_path: Path,
    ssh_servers: list[tuple[subprocess.Popen[bytes], int, Path]],
) -> None:
    local_root = tmp_path / "local"
    local_root.mkdir()
    (local_root / "push").mkdir()
    (local_root / "pull").mkdir()
    (local_root / "push" / "from-local.txt").write_text("local data", encoding="utf-8")

    store = Store(tmp_path / "app-data")
    service = AppService(store, [Root("local", "Local files", local_root)])
    remotes: list[str] = []
    remote_directories: list[Path] = []
    for index, (_server, port, authorized_keys) in enumerate(ssh_servers):
        created = service.create_remote(
            {
                "name": f"Test remote {index}",
                "host": "127.0.0.1",
                "port": port,
                "username": getpass.getuser(),
            }
        )
        authorized_keys.write_text(created["public_key"] + "\n", encoding="utf-8")
        candidate = service.discover_host_key(created["id"])
        service.confirm_host_key(created["id"], candidate["candidate"], candidate["fingerprint"])
        connection = service.test_remote(created["id"])
        assert connection["post_quantum"] is True
        remotes.append(created["id"])
        remote_root = ssh_servers[index][2].parent / "files"
        remote_root.mkdir()
        (remote_root / "source").mkdir()
        (remote_root / "from-local").mkdir()
        (remote_root / "to-remote").mkdir()
        (remote_root / "source" / "from-remote.txt").write_text("remote data", encoding="utf-8")
        remote_directories.append(remote_root)

    push = TransferJob(
        "push",
        "local to remote",
        Endpoint("local", "push/", root_id="local"),
        Endpoint("remote", f"{remote_directories[0] / 'from-local'}/", remote_id=remotes[0]),
    )
    result = service._execute_job(push, dry_run=False, timeout=30)
    assert result[0].returncode == 0
    assert (remote_directories[0] / "from-local" / "from-local.txt").read_text() == "local data"

    pull = TransferJob(
        "pull",
        "remote to local",
        Endpoint("remote", f"{remote_directories[0] / 'source'}/", remote_id=remotes[0]),
        Endpoint("local", "pull/", root_id="local"),
    )
    result = service._execute_job(pull, dry_run=False, timeout=30)
    assert result[0].returncode == 0
    pulled_file = local_root / "pull" / "from-remote.txt"
    assert pulled_file.exists(), (result[0].stdout, list(local_root.rglob("*")))
    assert pulled_file.read_text() == "remote data"

    relay = TransferJob(
        "relay",
        "remote to remote",
        Endpoint("remote", f"{remote_directories[0] / 'source'}/", remote_id=remotes[0]),
        Endpoint("remote", f"{remote_directories[1] / 'to-remote'}/", remote_id=remotes[1]),
        relay_limit_mb=64,
    )
    preview = service._execute_job(relay, dry_run=True, timeout=30)
    assert [result.returncode for result in preview] == [0, 0]
    assert not (remote_directories[1] / "to-remote" / "from-remote.txt").exists()
    progress: list[str] = []
    results = service._execute_job(relay, dry_run=False, timeout=30, progress=progress.append)
    assert [result.returncode for result in results] == [0, 0]
    assert (remote_directories[1] / "to-remote" / "from-remote.txt").read_text() == "remote data"
    assert any("%" in message for message in progress)
    assert not list(store.data_dir.glob("relay-*"))
