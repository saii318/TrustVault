"""Private file storage and document integrity helpers."""

import hashlib
import uuid
from pathlib import Path

from django.conf import settings
from django.core.files.storage import FileSystemStorage


class PrivateFileSystemStorage(FileSystemStorage):
    """File storage rooted outside public static/media serving."""

    def __init__(self, *args, **kwargs):
        kwargs.setdefault("location", str(settings.PRIVATE_STORAGE_ROOT))
        kwargs.setdefault("base_url", None)
        super().__init__(*args, **kwargs)

    def url(self, name):
        raise PermissionError(
            "Private storage files do not expose public URLs."
        )


def get_private_storage():
    """Return private filesystem storage (dev/test) or private S3 storage (prod)."""

    if getattr(settings, "USE_S3_PRIVATE_STORAGE", False):
        from storages.backends.s3boto3 import S3Boto3Storage

        class PrivateS3Storage(S3Boto3Storage):
            default_acl = None
            querystring_auth = False
            file_overwrite = False
            location = "private_documents"
            addressing_style = "path"
            signature_version = "s3v4"

            def url(self, name):
                raise PermissionError(
                    "Private S3 storage files do not expose public URLs."
                )

        return PrivateS3Storage()

    return PrivateFileSystemStorage()


private_storage = PrivateFileSystemStorage()


def get_private_storage_root() -> Path:
    """Return the configured local private storage root directory."""
    return Path(settings.PRIVATE_STORAGE_ROOT)


def generate_storage_key(ext: str) -> str:
    """Generate a randomized UUID storage key with no user-controlled path segments."""

    clean_ext = ext.lower() if ext.startswith(".") else f".{ext.lower()}"

    return f"documents/{uuid.uuid4().hex}/{uuid.uuid4().hex}{clean_ext}"


def sha256_for_filefield(file_field, chunk_size: int = 1024 * 1024) -> str:
    """Compute SHA-256 for a Django FileField without loading whole file into memory."""

    hasher = hashlib.sha256()
    file_obj = file_field

    try:
        file_obj.open("rb")

        for chunk in file_obj.chunks(chunk_size):
            hasher.update(chunk)

    finally:
        try:
            file_obj.close()
        except Exception:
            pass

    return hasher.hexdigest()


def safe_delete_stored_file(file_field) -> None:
    """Best-effort deletion of a stored file on failed transaction or document delete."""

    if not file_field or not getattr(file_field, "name", ""):
        return

    try:
        storage = file_field.storage
        name = file_field.name

        if storage.exists(name):
            storage.delete(name)

    except Exception:
        pass