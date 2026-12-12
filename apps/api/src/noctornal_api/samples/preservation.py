"""The preservation store: rejected samples held under a legal hold, and the comparison of a held copy."""
from __future__ import annotations

import hashlib
from uuid import UUID

import psycopg

from noctornal_api.objectstore.errors import ObjectMissing, StoreError, StoreRefusal
from noctornal_api.objectstore.pools import bounded_http as _bounded_http
from noctornal_api.objectstore.store import open_store
from noctornal_api.samples.errors import (
    HeldKeyUnavailable,
    PreservationUnconfirmed,
    PreservationUnverified,
    SampleError,
)
from noctornal_api.samples.records import (
    PreservedObject,
)
from noctornal_api.samples.storage import (
    _store_settings,
)
from noctornal_api.security import envelope


class PreservationStorage:
    """The preservation bucket: where a rejected sample's ciphertext goes instead of being destroyed.

    Separate from `SampleStorage` for the same reason that store is separate from evidence: its own bucket
    (`PRESERVE_BUCKET`, default `noctornal-preserved`) and credentials (`PRESERVE_ENDPOINT` /
    `PRESERVE_ACCESS_KEY` / `PRESERVE_SECRET_KEY`). Those fall back to the `SAMPLE_*` variables and then
    the evidence store's (`OBJECT_STORE_*`, then `MINIO_*`) only so a single-node development stack works;
    a deployment gives this bucket its own account, and infra/production/compose.yml mints one when the
    variables are set. Reached through the object store seam (role `preserve`); `store` is the
    `ObjectStore`.

    The bucket is created with object lock and no default retention. The protection is a per-object legal
    hold on the one version this process wrote, which has no expiry for a clock to run out.

    There is deliberately no `delete` and no method that lifts a hold: retrieval reads a held object and
    leaves the hold where it was. Lifting a hold is an operator's act under counsel's instruction, outside
    the product.
    """

    def __init__(self) -> None:
        settings = _store_settings("preserve")
        if not settings.configured:
            raise SampleError(
                "the preservation store is not configured: set "
                "PRESERVE_ENDPOINT / PRESERVE_ACCESS_KEY / PRESERVE_SECRET_KEY "
                "(a deployment should give the preservation bucket its own "
                "credentials), or set NOCTORNAL_REJECTED_SAMPLE_DISPOSITION "
                "deliberately")
        self.bucket = settings.bucket
        self.store = open_store(settings, http=_bounded_http(resend_writes=False))

    def _lock_hint(self, exc: StoreRefusal) -> bool:
        """Whether a refused held PUT means the bucket has no object lock. The bucket's own account of
        itself decides where it gives one (advisory, and only ever used to word a failure); where it will
        not say, the codes a store gives an unlocked bucket do. A message is never read: a store's words
        are not a portable signal (docs/22)."""
        try:
            lock = self.store.bucket_capabilities(self.bucket).object_lock
        except StoreError:
            lock = None
        if lock is not None:
            return lock is False
        return exc.code in ("InvalidRequest", "ObjectLockConfigurationNotFoundError")

    def _create_with_lock(self) -> str:
        if self.store.profile == "minio":
            return "It must be created with object lock (mc mb --with-lock)"
        return "It must be created with object lock enabled and versioning on"

    def preserve(self, key: str, data: bytes) -> PreservedObject:
        """Write, hold, and prove both, or raise saying what now exists.

        The hold is set in the write (`legal_hold=True` on the PUT), so the object is never in the bucket
        unheld. The store is then asked, about the exact version it returned, what it holds: the size must
        be the size written and the hold must read back ON. A bucket created without object lock refuses
        the held PUT, and that is translated into a sentence naming the bucket and what to do.

        The caller must be able to tell three failures apart: the store refused the PUT, so nothing was
        written (`SampleError`); the PUT got no answer, so a held version may exist
        (`PreservationUnconfirmed`); or the PUT returned and the read-back failed or disagreed, so a held
        version does exist (`PreservationUnverified`, naming it). The read-back messages say "hold", never
        the two words the console reads as "record the rejection only", because once a held copy exists
        that is the one way out that strands it.
        """
        try:
            written = self.store.put(self.bucket, key, data,
                                     media_type="application/octet-stream",
                                     legal_hold=True)
        except StoreRefusal as exc:
            if self._lock_hint(exc):
                raise SampleError(
                    f"the preservation bucket {self.bucket!r} would not take a "
                    f"legal hold ({exc.code}: {exc.message}). "
                    f"{self._create_with_lock()}; object "
                    f"lock cannot be switched on afterwards, so an unlocked "
                    f"bucket has to be replaced.") from exc
            raise SampleError(
                f"the preservation store refused the copy ({exc.code}: "
                f"{exc.message})") from exc
        except Exception as exc:
            raise PreservationUnconfirmed(
                f"the preservation store did not answer the held copy "
                f"({type(exc).__name__}: {exc}), so a held version may or "
                f"may not now exist at {self.bucket}/{key}",
                self.bucket, key) from exc
        version = written.version_id
        made = PreservedObject(self.bucket, key, version, len(data))
        try:
            stat = self.store.head(self.bucket, key, version_id=version)
            if stat.size != len(data):
                raise SampleError(
                    f"the preservation store reports {stat.size} bytes at "
                    f"{self.bucket}/{key} after {len(data)} were written")
            if not self.store.legal_hold_is_on(self.bucket, key, version):
                raise SampleError(
                    f"the preservation store accepted {self.bucket}/{key} but "
                    f"does not report the hold as on")
        except SampleError as exc:
            raise PreservationUnverified(str(exc), made) from exc
        except Exception as exc:
            raise PreservationUnverified(
                f"the held copy was written to {self.bucket}/{key} but could "
                f"not be read back ({type(exc).__name__}: {exc})",
                made) from exc
        return PreservedObject(self.bucket, key, version, stat.size)

    def latest_held(self, key: str) -> PreservedObject | None:
        """The newest version at `key`, if the store holds one under a hold.

        For a rejection whose working copy is already gone because an earlier attempt deleted it and then
        failed to record: the retry adopts the held copy instead of steering the analyst to a record-only
        rejection that would leave it named by no row. A plain HEAD and a hold read, which the
        preservation account's policy allows; it may not list versions. The caller still proves the bytes
        are this sample's before recording anything."""
        try:
            stat = self.store.head(self.bucket, key)
        except ObjectMissing:
            return None
        if not self.store.legal_hold_is_on(self.bucket, key, stat.version_id):
            return None
        return PreservedObject(self.bucket, key, stat.version_id, stat.size)

    def get(self, key: str, *, version_id: str | None = None,
            bucket: str | None = None) -> bytes:
        """The held ciphertext, read in place. `bucket` is the one the
        sample's row names, which outlives a later change of
        `PRESERVE_BUCKET`."""
        return self.store.get(bucket or self.bucket, key, version_id=version_id)

    def is_held(self, key: str, *, version_id: str | None = None,
                bucket: str | None = None) -> bool:
        return self.store.legal_hold_is_on(bucket or self.bucket, key, version_id)


def held_ciphertext_differs(conn: psycopg.Connection, sample_id: UUID, ciphertext: bytes) -> str | None:
    """None when `ciphertext` is this sample's: it opens, under the sample's own data key, to the size and
    the SHA-256 its row records (and the SHA-1 and MD5 where the row has them), else the first fact it
    disagrees with in one word (`size`, `sha256`, `sha1`, `md5`).

    The proof `_adopt_held_copy` and `_verified_plaintext` make before they trust held bytes, for a caller
    that has no sample to read and no actor to name: the restore, which proves a mirror file before it
    puts it anywhere. A sample row carries no BLAKE3, so none is checked. The key is read through its
    definer (0180), which answers an exempt caller (the system role); the plaintext exists in this
    process's memory for the length of the hashes and is never written, rendered or logged
    (invariant 10). Raises `HeldKeyUnavailable` when the key cannot be opened."""
    row = conn.execute(
        """SELECT s.sha256, s.sha1, s.md5, s.byte_size, k.data_key_ciphertext, k.data_key_id
             FROM lab.sample s
             LEFT JOIN LATERAL lab.sample_data_key(s.id) k ON true
            WHERE s.id = %s""", (sample_id,)).fetchone()
    if row is None:
        raise SampleError("no such sample")
    sha256, sha1, md5, size, blob, key_id = row
    if not blob:
        raise HeldKeyUnavailable("this sample has no data key")
    if len(ciphertext) != size:
        return "size"
    try:
        data_key = bytes.fromhex(envelope.decrypt(bytes(blob), key_id=key_id))
    except Exception as err:
        raise HeldKeyUnavailable(type(err).__name__) from err
    plain = _xor_stream(ciphertext, data_key)
    try:
        if hashlib.sha256(plain).digest() != bytes(sha256):
            return "sha256"
        if sha1 is not None and hashlib.sha1(plain, usedforsecurity=False).digest() != bytes(sha1):
            return "sha1"
        if md5 is not None and hashlib.md5(plain, usedforsecurity=False).digest() != bytes(md5):
            return "md5"
        return None
    finally:
        del plain


def _xor_stream(data: bytes, key: bytes) -> bytes:
    """Encrypt the sample at rest under its per-sample key.

    A keystream XOR: this is containment, not confidentiality. The bytes on disk are not recognisable as
    malware, so the operator's own EDR does not quarantine the evidence (docs/11), and nothing in the
    pipeline is a runnable file. Confidentiality comes from the bucket's access control, the origin split
    and the audit trail. A production deployment should replace this with AES-256-GCM streamed through the
    object store, which also gives integrity. Tampering is detected meanwhile because the bytes are
    re-verified against their recorded sha256 on every read (see `download`).

    The keystream is SHA-256(key || 8-byte big-endian counter), produced and XORed a megabyte at a time
    into one preallocated buffer, so the peak is the sample plus one chunk. Returns the buffer itself (a
    bytearray).
    """
    n = len(data)
    out = bytearray(n)
    view = memoryview(data)
    counter = 0
    for start in range(0, n, _XOR_CHUNK):
        end = min(n, start + _XOR_CHUNK)
        size = end - start
        blocks = (size + 31) // 32
        stream = b"".join(
            hashlib.sha256(key + (counter + i).to_bytes(8, "big")).digest()
            for i in range(blocks))
        counter += blocks
        mixed = (int.from_bytes(view[start:end], "little")
                 ^ int.from_bytes(stream[:size], "little"))
        out[start:end] = mixed.to_bytes(size, "little")
    return out


#: A multiple of the 32-byte keystream block, so the counter runs on
#: across chunks exactly as it did in one piece.
_XOR_CHUNK = 1 << 20
