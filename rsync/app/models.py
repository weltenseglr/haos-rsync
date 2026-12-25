"""Typed domain models and validation for the guided rsync app."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal
from uuid import uuid4


class AppError(Exception):
    """Base class for errors safe to show in the UI."""


class ValidationError(AppError):
    """Input is invalid or outside the configured policy."""


class NotFoundError(AppError):
    """A requested object does not exist."""


class HostKeyMismatchError(AppError):
    """The server host key differs from the user's saved pin."""


class PostQuantumNegotiationError(AppError):
    """The SSH server did not negotiate a post-quantum hybrid KEX."""


class TransferError(AppError):
    """A transfer failed."""


EndpointKind = Literal["local", "remote"]


@dataclass(frozen=True, slots=True)
class Root:
    id: str
    label: str
    path: Path

    @classmethod
    def from_mapping(cls, value: dict[str, Any]) -> Root:
        return cls(str(value["id"]), str(value["label"]), Path(str(value["path"])))


@dataclass(frozen=True, slots=True)
class Remote:
    id: str
    name: str
    host: str
    port: int
    username: str
    key_id: str
    host_key: str | None = None
    allow_classical_fallback: bool = False

    @classmethod
    def from_mapping(cls, value: dict[str, Any]) -> Remote:
        return cls(
            id=str(value["id"]),
            name=str(value["name"]),
            host=str(value["host"]),
            port=int(value.get("port", 22)),
            username=str(value["username"]),
            key_id=str(value["key_id"]),
            host_key=value.get("host_key"),
            allow_classical_fallback=bool(value.get("allow_classical_fallback", False)),
        )


@dataclass(frozen=True, slots=True)
class Endpoint:
    kind: EndpointKind
    path: str
    remote_id: str | None = None
    root_id: str | None = None

    @classmethod
    def from_mapping(cls, value: dict[str, Any]) -> Endpoint:
        kind = value.get("kind")
        path = str(value.get("path", ""))
        remote_id = value.get("remote_id")
        root_id = value.get("root_id")
        if kind not in {"local", "remote"} or not path:
            raise ValidationError("Each endpoint needs a type and a path.")
        if kind == "remote" and not remote_id:
            raise ValidationError("Choose a remote for the remote endpoint.")
        if kind == "local" and remote_id:
            raise ValidationError("A local endpoint cannot have a remote selected.")
        if kind == "local" and not root_id:
            raise ValidationError("Choose an allowed local folder.")
        if kind == "remote" and root_id:
            raise ValidationError("A remote endpoint cannot have a local folder selected.")
        return cls(
            kind=kind,
            path=path,
            remote_id=str(remote_id) if remote_id else None,
            root_id=str(root_id) if root_id else None,
        )


@dataclass(frozen=True, slots=True)
class TransferJob:
    id: str
    name: str
    source: Endpoint
    destination: Endpoint
    options: tuple[str, ...] = ("-a", "--human-readable", "--partial")
    delete: bool = False
    schedule: str | None = None
    timezone: str = "UTC"
    enabled: bool = True
    relay_limit_mb: int = 4096

    @classmethod
    def from_mapping(cls, value: dict[str, Any]) -> TransferJob:
        raw_options = value.get("options", ["-a", "--human-readable", "--partial"])
        if not isinstance(raw_options, list) or not all(isinstance(item, str) for item in raw_options):
            raise ValidationError("Transfer options must be a list of strings.")
        if any(item.startswith("-") and item in {"--rsh", "-e", "--rsync-path"} for item in raw_options):
            raise ValidationError("SSH transport options are managed by the app.")
        job_id = str(value.get("id") or uuid4().hex)
        schedule = value.get("schedule")
        return cls(
            id=job_id,
            name=str(value.get("name", "Transfer"))[:100],
            source=Endpoint.from_mapping(value.get("source", {})),
            destination=Endpoint.from_mapping(value.get("destination", {})),
            options=tuple(raw_options),
            delete=bool(value.get("delete", False)),
            schedule=str(schedule) if schedule else None,
            timezone=str(value.get("timezone", "UTC")),
            enabled=bool(value.get("enabled", True)),
            relay_limit_mb=int(value.get("relay_limit_mb", 4096)),
        )


def new_id() -> str:
    return uuid4().hex
