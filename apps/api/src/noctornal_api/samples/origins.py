"""Invariant 10's configuration: the application, public and sample origins, the split between
them, and the CORS answer a download gives."""
from __future__ import annotations

import hashlib
import os
import re
from dataclasses import dataclass
from urllib.parse import urlsplit

from noctornal_api.samples.constants import (
    log,
)
from noctornal_api.samples.errors import (
    SampleError,
)


def sample_origin() -> str:
    """The separate origin sample bytes may be served from, as configured (trailing slash stripped).

    Empty means "not configured", and `download()` then refuses: invariant 10 is a runtime check, not a
    deployment note. This is the raw setting, so the register can quote what the operator typed; the
    verdict on it is `origin_split()`'s.
    """
    return os.environ.get("NOCTORNAL_SAMPLE_ORIGIN", "").strip().rstrip("/")


#: What `transports.base_url()` falls back to. Restated here rather than
#: imported so this module -- which the HTTP layer imports at startup --
#: does not pull the mail transports in with it; a test reads both and
#: insists they are the same string.
_DEFAULT_APP_ORIGIN = "http://127.0.0.1:8000"


def app_origin() -> str:
    """The application origin, as configured: `NOCTORNAL_BASE_URL`, the
    variable email links are already built from. A deployment has exactly
    one console origin and that variable is where it is written down."""
    return os.environ.get("NOCTORNAL_BASE_URL", _DEFAULT_APP_ORIGIN).strip().rstrip("/")


def public_origin() -> str:
    """The origin this process is served at: `NOCTORNAL_PUBLIC_ORIGIN`, defaulting to the application origin.

    The default is the safe direction: a process that does not say which origin it serves is taken to be
    the application, which refuses to hand over sample bytes.
    """
    return (os.environ.get("NOCTORNAL_PUBLIC_ORIGIN", "").strip().rstrip("/")
            or app_origin())


#: A URL's userinfo: everything before the LAST "@" ahead of any query or fragment, with the scheme kept when
#: there is one. `https://user:secret@host` is the usual way a credential ends up in an origin setting; a
#: password may hold an "@" or a "/" of its own, and a value with no scheme may carry userinfo too. A query
#: stays as it was, so the log still shows the operator what they set.
_USERINFO = re.compile(r"^(?P<scheme>[A-Za-z][A-Za-z0-9+.-]*://)?[^?#]*@")


def masked_origin(raw: str) -> str:
    """`raw` as an origin setting with its userinfo masked, for a log line or the readiness register: a
    credential in the value is the operator's mistake and must not travel on."""
    return _USERINFO.sub(lambda m: (m.group("scheme") or "") + "***@", raw)


#: What `origin_split` says when `NOCTORNAL_SAMPLE_ORIGIN` is set and is not an origin. The same sentence for
#: every such value, because the refusal reaches a caller with no session (the download routes ask the split
#: before they read one) and a signed-in account that reads the policy: a setting that holds credentials, a
#: path or a host name must not be told back to either. The log has the value.
_SAMPLE_ORIGIN_UNUSABLE = (
    "sample downloads are refused: NOCTORNAL_SAMPLE_ORIGIN is set to a value "
    "that is not an origin. It must be scheme://host[:port] with no path, "
    "query or credentials. A path is a location on an origin, not an origin, "
    "and app.internal/samples is not separate from app.internal. The value "
    "is in the server log.")

#: The values already put in the log, by digest, so a refusal asked for on every download is one line.
_NOTED_UNUSABLE: set[str] = set()


def _note_unusable_origin(setting: str, raw: str) -> None:
    """Put an origin setting that cannot be read in the server log, once per value, with any userinfo masked.

    The operator needs the value to find the mistake; the caller who is refused does not (see
    `_SAMPLE_ORIGIN_UNUSABLE`), and a credential in the value must not reach the log either."""
    digest = hashlib.sha256(raw.encode("utf-8", "replace")).hexdigest()
    if digest in _NOTED_UNUSABLE or len(_NOTED_UNUSABLE) >= 16:
        return
    _NOTED_UNUSABLE.add(digest)
    log.warning("%s is set to %r, which is not an origin (scheme://host[:port], with no path, query or "
                "credentials); the value is shown with any userinfo masked", setting,
                masked_origin(raw)[:200])


def normalise_origin(value: str, *, allow_path: bool = False) -> str | None:
    """`scheme://host[:port]`, lower-cased, default port dropped, or None when not an http(s) origin.

    One normaliser, because the split is decided by string equality and the download, the UI's CSP and
    the cross-origin answer must agree on "the same origin". `allow_path` is for the application origin:
    `NOCTORNAL_BASE_URL` may carry a path prefix, and only its origin is compared. The sample origin may
    not carry a path: `app.internal/samples` is not a separate origin (docs/11).
    """
    parts = urlsplit(value.strip())
    if parts.scheme not in ("http", "https") or not parts.netloc:
        return None
    if parts.username is not None or parts.password is not None:
        return None
    if not allow_path and (parts.path not in ("", "/") or parts.query
                           or parts.fragment):
        return None
    try:
        port = parts.port
    except ValueError:
        return None
    host = (parts.hostname or "").lower()
    if not host:
        return None
    if ":" in host:              # IPv6 literal: hostname strips the brackets
        host = f"[{host}]"
    default = 443 if parts.scheme == "https" else 80
    suffix = f":{port}" if port and port != default else ""
    return f"{parts.scheme}://{host}{suffix}"


@dataclass(frozen=True)
class OriginSplit:
    """The three origins invariant 10 turns on, normalised, and the verdict they give for this process.

    `role` is one of:

    - `unconfigured`: `NOCTORNAL_SAMPLE_ORIGIN` is unset, the control is off and every download refuses;
    - `invalid`: it is set but is not an origin;
    - `same_origin`: it names the application origin, which is not a split, so the download refuses;
    - `app`: this process is the application: it refuses and names the sample origin to fetch from;
    - `sample`: this process is the sample origin: it serves.

    `refusal` is why `download()` refuses on this process, or None when it serves. `split_problem` is the
    subset of refusals about the deployment rather than about which process this is; the register and the
    policy endpoint report it, and the console shows it instead of a download button.
    """

    role: str
    sample: str | None
    app: str | None
    this: str | None
    refusal: str | None

    @property
    def serves_here(self) -> bool:
        return self.refusal is None

    @property
    def split_problem(self) -> str | None:
        if self.role in ("unconfigured", "invalid", "same_origin"):
            return self.refusal
        return None


def origin_split(*, this: str | None = None) -> OriginSplit:
    """Decide the origin split from configuration alone.

    `this` overrides `public_origin()` so service tests can stand a call on one process or the other.
    Nothing in the HTTP layer passes it: the Host header is never an input.
    """
    raw_sample = sample_origin()
    raw_app = app_origin()
    raw_this = this if this is not None else public_origin()
    app = normalise_origin(raw_app, allow_path=True)
    this_origin = normalise_origin(raw_this, allow_path=True)

    if not raw_sample:
        return OriginSplit(
            "unconfigured", None, app, this_origin,
            "sample downloads are refused: NOCTORNAL_SAMPLE_ORIGIN is not "
            "configured, so there is no separate origin to serve hostile "
            "bytes from and the origin split is OFF. Invariant 10 is not a "
            "deployment suggestion.")
    sample = normalise_origin(raw_sample)
    if sample is None:
        _note_unusable_origin("NOCTORNAL_SAMPLE_ORIGIN", raw_sample)
        return OriginSplit("invalid", None, app, this_origin, _SAMPLE_ORIGIN_UNUSABLE)
    if app is not None and sample == app:
        return OriginSplit(
            "same_origin", sample, app, this_origin,
            f"sample downloads are refused: NOCTORNAL_SAMPLE_ORIGIN equals "
            f"the application origin ({app}, from NOCTORNAL_BASE_URL). Two "
            f"names for one origin is not a split, and serving hostile bytes "
            f"there is a drive-by attack on every analyst's session. "
            f"Give samples their own host.")
    if this_origin != sample:
        if this_origin is None:
            _note_unusable_origin("NOCTORNAL_PUBLIC_ORIGIN or NOCTORNAL_BASE_URL", raw_this)
        return OriginSplit(
            "app", sample, app, this_origin,
            f"sample bytes are served only from the configured sample origin, "
            f"never from the application origin: fetch this download from "
            f"{sample}. This process is configured as "
            f"{this_origin or 'a value that is not an origin'} "
            f"(NOCTORNAL_PUBLIC_ORIGIN, or NOCTORNAL_BASE_URL when that is unset).")
    return OriginSplit("sample", sample, app, this_origin, None)


def download_cors_headers(origin_header: str | None) -> dict[str, str]:
    """The headers that let the console on the application origin read a download from this process.

    Non-empty only when this process is the sample origin and the request's `Origin` is the application's.
    The allowed origin is the configured application origin, never an echo of the header. There is no
    `Access-Control-Allow-Credentials`, so no cookie crosses: the console proves itself with a one-shot
    download ticket in the form body (0061). The redemption sends no header of its own, because one outside
    the CORS safelist would trigger a preflight and `app._preflight` admits `authorization` alone.

    Without this answer the browser performs the request and then refuses to show the page the bytes.
    """
    split = origin_split()
    if not split.serves_here or split.app is None:
        return {}
    if normalise_origin(origin_header or "") != split.app:
        return {}
    return {
        "Access-Control-Allow-Origin": split.app,
        "Access-Control-Expose-Headers":
            "Content-Disposition, X-Sample-Archive-Password",
        "Vary": "Origin",
    }


def _mint_split(request_origin: str | None) -> OriginSplit:
    """The two configuration refusals every ticket mint makes before it looks at anything.

    Shared by `issue_download_ticket` and the retrieval mint (0063) so they state the same ones.

    - `split_problem`: the control is off, the value is not an origin, or it is a second name for the
      application's. A ticket whose `download_url` points at an origin that refuses every download is
      worse than a refusal here;
    - this process is the sample origin, which serves sample bytes and nothing else, and on which no
      analyst session may run.
    """
    split = origin_split(this=request_origin)
    if split.split_problem is not None:
        raise SampleError(split.split_problem)
    if split.serves_here:
        raise SampleError(
            "download tickets are minted on the application origin and "
            "redeemed here. This process is configured as the sample "
            f"origin ({split.sample}), which serves sample bytes and "
            f"nothing else; ask {split.app} for a ticket.")
    return split
