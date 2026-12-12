"""The working sample store: one object per SHA-256, reached through the object-store seam."""
from __future__ import annotations

from noctornal_api.objectstore.pools import bounded_http as _bounded_http
from noctornal_api.objectstore.settings import StoreConfigError
from noctornal_api.objectstore.settings import resolve as _resolve_store
from noctornal_api.objectstore.store import open_store
from noctornal_api.objectstore.versions import BytesKept, delete_working_object
from noctornal_api.samples.errors import (
    SampleError,
)

# ---------------------------------------------------------------------------
# Records
# ---------------------------------------------------------------------------

def _missing(exc: BaseException) -> bool:
    """Whether a failed working-store read means the object is not there,
    as opposed to the store not answering. KeyError is the test doubles'
    spelling of NoSuchKey."""
    if isinstance(exc, KeyError):
        return True
    return getattr(exc, "code", None) in ("NoSuchKey", "NoSuchObject")


def _store_settings(role: str):
    """`role`'s store settings through the one reader, a setting it will not guess at as a SampleError."""
    try:
        return _resolve_store(role)
    except StoreConfigError as exc:
        raise SampleError(str(exc)) from exc


class SampleStorage:
    """The sample bucket. docs/11: "Bucket separate from evidence, WORM, no public access, no CDN, own
    credentials."

    Its own credentials, so a compromise of the evidence path does not reach the malware store or vice
    versa. `SAMPLE_ACCESS_KEY` falls back to the evidence store's (`OBJECT_STORE_*`, then `MINIO_*`) only
    for a single-node development stack. Reached through the object store seam (role `sample`); `store`
    is the `ObjectStore`.
    """

    def __init__(self) -> None:
        settings = _store_settings("sample")
        if not settings.configured:
            raise SampleError(
                "sample storage is not configured: set SAMPLE_ENDPOINT / "
                "SAMPLE_ACCESS_KEY / SAMPLE_SECRET_KEY (a deployment should "
                "give the sample bucket its own credentials, not the evidence "
                "bucket's)")
        self._bucket = settings.bucket
        self.store = open_store(settings, http=_bounded_http())

    def put(self, key: str, data: bytes) -> None:
        # Never the real type. Nothing about a sample is ever parsed by
        # anything, and a Content-Type is a hint to parse.
        self.store.put(self._bucket, key, data,
                       media_type="application/octet-stream")

    def get(self, key: str) -> bytes:
        return self.store.get(self._bucket, key)

    def delete(self, key: str) -> None:
        """Remove the sample's ciphertext, every version of it on a versioned bucket, or raise
        (`objectstore.versions.delete_working_object`)."""
        try:
            delete_working_object(self.store, self._bucket, key)
        except BytesKept as exc:
            raise SampleError(str(exc)) from exc
