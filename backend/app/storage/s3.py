"""boto3 adapter for MinIO / any S3-compatible versioned store (SPEC 1.2).

Errors are mapped onto the sanitized :mod:`object_store` hierarchy so no endpoint,
bucket, key or botocore message ever reaches an HTTP response.
"""

from __future__ import annotations

import base64
from collections.abc import Mapping
from typing import Any

import boto3  # type: ignore[import-untyped]
from botocore.config import Config  # type: ignore[import-untyped]
from botocore.exceptions import (  # type: ignore[import-untyped]
    BotoCoreError,
    ClientError,
)

from backend.app.storage.object_store import (
    IntegrityViolation,
    ObjectNotFound,
    ObjectVersion,
    StorageAccessDenied,
    StorageError,
    StorageUnavailable,
)

_NOT_FOUND = frozenset({"NoSuchKey", "NoSuchVersion", "NoSuchBucket", "404", "NotFound"})
_DENIED = frozenset({"AccessDenied", "403", "AllAccessDisabled"})
_DIGEST_MISMATCH = frozenset({"BadDigest", "InvalidDigest", "XAmzContentChecksumMismatch",
                              "XAmzContentSHA256Mismatch"})


def _translate(exc: Exception) -> StorageError:
    if isinstance(exc, ClientError):
        code = str(exc.response.get("Error", {}).get("Code", ""))
        if code in _NOT_FOUND:
            return ObjectNotFound("object not found")
        if code in _DENIED:
            return StorageAccessDenied("access denied")
    return StorageUnavailable("object storage unavailable")


class S3ObjectStore:
    """Versioned S3 client; the caller's identity determines what is permitted."""

    def __init__(self, client: Any) -> None:
        self._client = client

    @classmethod
    def from_settings(
        cls, *, endpoint: str, access_key: str | None, secret_key: str | None,
        region: str = "us-east-1", ca_file: str | None = None,
    ) -> S3ObjectStore:  # pragma: no cover - requires a live endpoint
        client = boto3.client(
            "s3", endpoint_url=endpoint, aws_access_key_id=access_key,
            aws_secret_access_key=secret_key, region_name=region,
            verify=ca_file if ca_file else True,
            config=Config(signature_version="s3v4", retries={"max_attempts": 3},
                          s3={"addressing_style": "path"}),
        )
        return cls(client)

    def put(self, bucket: str, key: str, body: bytes,
            metadata: Mapping[str, str] | None = None, *, sha256: str | None = None) -> str:
        """``PutObject`` verified from the write itself (no ``GetObject`` needed).

        With ``sha256`` the request carries ``x-amz-checksum-sha256``: the server
        recomputes it over the bytes it received and rejects a mismatch
        (``BadDigest``). The response must name a real version id and an ETag, and a
        returned checksum must equal ours.
        """
        params: dict[str, Any] = {"Bucket": bucket, "Key": key, "Body": body,
                                  "Metadata": dict(metadata or {})}
        expected = None
        if sha256 is not None:
            expected = base64.b64encode(bytes.fromhex(sha256)).decode("ascii")
            params["ChecksumSHA256"] = expected
        try:
            response = self._client.put_object(**params)
        except ClientError as exc:
            code = str(exc.response.get("Error", {}).get("Code", ""))
            if code in _DIGEST_MISMATCH:
                raise IntegrityViolation("uploaded bytes failed checksum verification") from None
            raise _translate(exc) from None
        except BotoCoreError as exc:
            raise _translate(exc) from None
        version_id = response.get("VersionId")
        if not version_id or version_id == "null":
            raise StorageUnavailable("bucket versioning is not enabled")
        if not str(response.get("ETag") or "").strip('"'):
            raise IntegrityViolation("PUT response carried no ETag")
        returned = response.get("ChecksumSHA256")
        if expected is not None and returned is not None and returned != expected:
            raise IntegrityViolation("PUT response checksum does not match the upload")
        return str(version_id)

    def get(self, bucket: str, key: str, version_id: str) -> ObjectVersion:
        try:
            response = self._client.get_object(Bucket=bucket, Key=key, VersionId=version_id)
            body = response["Body"].read()
        except (ClientError, BotoCoreError) as exc:
            raise _translate(exc) from None
        metadata = {str(k): str(v) for k, v in (response.get("Metadata") or {}).items()}
        return ObjectVersion(bucket, key, str(response.get("VersionId", version_id)),
                             bytes(body), metadata)

    def latest(self, bucket: str, prefix: str) -> ObjectVersion | None:
        best: tuple[str, str] | None = None
        try:
            paginator = self._client.get_paginator("list_object_versions")
            for page in paginator.paginate(Bucket=bucket, Prefix=prefix):
                for version in page.get("Versions", []):
                    if version.get("IsLatest") and (best is None or version["Key"] > best[0]):
                        best = (str(version["Key"]), str(version["VersionId"]))
        except (ClientError, BotoCoreError) as exc:
            raise _translate(exc) from None
        return None if best is None else self.get(bucket, best[0], best[1])

    def delete_version(self, bucket: str, key: str, version_id: str) -> None:
        try:
            self._client.delete_object(Bucket=bucket, Key=key, VersionId=version_id)
        except (ClientError, BotoCoreError) as exc:
            raise _translate(exc) from None

    def check(self, buckets: tuple[str, ...]) -> None:
        for bucket in buckets:
            try:
                self._client.head_bucket(Bucket=bucket)
            except (ClientError, BotoCoreError):
                raise StorageUnavailable("bucket unavailable") from None
