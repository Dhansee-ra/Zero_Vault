"""Object storage abstraction supporting AWS S3 (production) and MinIO (local dev)."""

from dataclasses import dataclass

import boto3
from botocore.client import Config as BotoConfig
from botocore.exceptions import BotoCoreError, ClientError

from app.core.config import get_settings
from app.core.exceptions import StorageServiceError
from app.core.logging import get_logger

logger = get_logger(__name__)


@dataclass
class ObjectMetadata:
    object_key: str
    content_length: int
    etag: str


class S3StorageService:
    """Encapsulates S3-compatible object operations and presigned URL generation.

    Uses separate internal and public S3 clients so that FastAPI running inside
    Docker can talk to MinIO at `http://minio:9000` while generating presigned
    URLs signed for `http://localhost:9000` (reachable by the user's browser).
    """

    def __init__(self) -> None:
        settings = get_settings()
        self.bucket = settings.s3_bucket_name
        self.backend = settings.storage_backend.lower()
        self.region = settings.s3_region
        self.presign_ttl = settings.presigned_url_expire_seconds

        boto_cfg = BotoConfig(
            signature_version="s3v4",
            s3={"addressing_style": "path" if self.backend == "minio" else "virtual"},
        )

        common_kwargs: dict[str, object] = {
            "service_name": "s3",
            "region_name": self.region,
            "config": boto_cfg,
        }
        if settings.aws_access_key_id and settings.aws_secret_access_key:
            common_kwargs["aws_access_key_id"] = settings.aws_access_key_id
            common_kwargs["aws_secret_access_key"] = settings.aws_secret_access_key

        internal_kwargs = dict(common_kwargs)
        public_kwargs = dict(common_kwargs)

        if self.backend == "minio":
            internal_kwargs["endpoint_url"] = settings.s3_endpoint_url
            public_kwargs["endpoint_url"] = settings.s3_public_endpoint_url or settings.s3_endpoint_url
        elif settings.s3_endpoint_url:
            internal_kwargs["endpoint_url"] = settings.s3_endpoint_url
            public_kwargs["endpoint_url"] = settings.s3_public_endpoint_url or settings.s3_endpoint_url

        self._internal_client = boto3.client(**internal_kwargs)
        self._public_client = boto3.client(**public_kwargs)

    def ensure_bucket_and_cors(self) -> None:
        """Ensure private bucket exists in local MinIO/dev and apply CORS rules."""
        settings = get_settings()
        try:
            self._internal_client.head_bucket(Bucket=self.bucket)
        except ClientError as exc:
            error_code = str(exc.response.get("Error", {}).get("Code", ""))
            if error_code in ("404", "NoSuchBucket", "NotFound"):
                create_kwargs: dict[str, object] = {"Bucket": self.bucket}
                if self.region != "us-east-1":
                    create_kwargs["CreateBucketConfiguration"] = {
                        "LocationConstraint": self.region
                    }
                self._internal_client.create_bucket(**create_kwargs)
                logger.info("created_s3_bucket", bucket=self.bucket, backend=self.backend)
            else:
                raise StorageServiceError(f"Failed to verify bucket {self.bucket}: {exc}") from exc

        cors_rules = {
            "CORSRules": [
                {
                    "AllowedHeaders": ["*"],
                    "AllowedMethods": ["GET", "PUT", "HEAD"],
                    "AllowedOrigins": settings.backend_cors_origins or ["*"],
                    "ExposeHeaders": ["ETag", "Content-Length"],
                    "MaxAgeSeconds": 3600,
                }
            ]
        }
        try:
            self._internal_client.put_bucket_cors(Bucket=self.bucket, CORSConfiguration=cors_rules)
        except (ClientError, BotoCoreError) as exc:
            logger.warning("s3_put_bucket_cors_skipped", error=str(exc))

    def generate_presigned_upload_url(
        self,
        object_key: str,
        content_length: int,
        expires_in: int | None = None,
    ) -> str:
        """Generate a short-lived presigned PUT URL enforcing exact Content-Length."""
        ttl = expires_in or self.presign_ttl
        try:
            return self._public_client.generate_presigned_url(
                ClientMethod="put_object",
                Params={
                    "Bucket": self.bucket,
                    "Key": object_key,
                    "ContentType": "application/octet-stream",
                    "ContentLength": content_length,
                },
                ExpiresIn=ttl,
            )
        except (ClientError, BotoCoreError) as exc:
            raise StorageServiceError(f"Could not generate presigned upload URL: {exc}") from exc

    def generate_presigned_download_url(
        self,
        object_key: str,
        expires_in: int | None = None,
    ) -> str:
        """Generate a short-lived presigned GET URL for encrypted ciphertext."""
        ttl = expires_in or self.presign_ttl
        try:
            return self._public_client.generate_presigned_url(
                ClientMethod="get_object",
                Params={
                    "Bucket": self.bucket,
                    "Key": object_key,
                },
                ExpiresIn=ttl,
            )
        except (ClientError, BotoCoreError) as exc:
            raise StorageServiceError(f"Could not generate presigned download URL: {exc}") from exc

    def head_object(self, object_key: str) -> ObjectMetadata:
        """Verify encrypted object exists in S3/MinIO and return its exact byte length."""
        try:
            resp = self._internal_client.head_object(Bucket=self.bucket, Key=object_key)
            return ObjectMetadata(
                object_key=object_key,
                content_length=int(resp["ContentLength"]),
                etag=str(resp.get("ETag", "")).strip('"'),
            )
        except ClientError as exc:
            code = str(exc.response.get("Error", {}).get("Code", ""))
            if code in ("404", "NoSuchKey", "NotFound"):
                raise StorageServiceError("Encrypted object was not found in storage") from exc
            raise StorageServiceError(f"Object verification failed: {exc}") from exc
        except BotoCoreError as exc:
            raise StorageServiceError(f"Storage service unreachable: {exc}") from exc

    def delete_object(self, object_key: str) -> None:
        """Delete an encrypted object from S3/MinIO."""
        try:
            self._internal_client.delete_object(Bucket=self.bucket, Key=object_key)
        except (ClientError, BotoCoreError) as exc:
            raise StorageServiceError(f"Failed to delete object: {exc}") from exc

    def check_health(self) -> bool:
        """Verify object storage bucket accessibility."""
        try:
            self._internal_client.head_bucket(Bucket=self.bucket)
            return True
        except Exception:
            return False


_storage_service: S3StorageService | None = None


def get_storage_service() -> S3StorageService:
    global _storage_service
    if _storage_service is None:
        _storage_service = S3StorageService()
    return _storage_service


def reset_storage_service() -> None:
    """Reset cached S3 client (useful in tests when env config changes)."""
    global _storage_service
    _storage_service = None
