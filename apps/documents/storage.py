"""Private file storage and document integrity helpers."""
import hashlib
from pathlib import Path

from django.conf import settings
from django.core.files.storage import FileSystemStorage


class PrivateFileSystemStorage(FileSystemStorage):
    """File storage rooted outside public static/media serving."""

    def __init__(self, *args, **kwargs):
        kwargs.setdefault("location", str(settings.PRIVATE_STORAGE_ROOT))
        kwargs.setdefault("base_url", None)
        super().__init__(*args, **kwargs)


private_storage = PrivateFileSystemStorage()


def get_private_storage_root() -> Path:
    """Return the configured local private storage root directory."""
    return Path(settings.PRIVATE_STORAGE_ROOT)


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
