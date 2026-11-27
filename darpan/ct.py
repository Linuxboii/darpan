"""Certificate Transparency lookup (crt.sh) and parsing of its JSON output."""

from __future__ import annotations

import json
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timezone

from . import __version__

CRTSH_URL = "https://crt.sh/"
USER_AGENT = f"darpan/{__version__}"

_LABEL_RE = re.compile(r"^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$")


class CTError(Exception):
    """Raised when the CT source cannot be queried or returns garbage."""


@dataclass
class Record:
    """Everything learned about one hostname from the CT log entries."""

    name: str
    seen_plain: bool = False
    seen_wildcard: bool = False
    cert_ids: set = field(default_factory=set)
    issuers: set = field(default_factory=set)
    first_seen: str | None = None  # earliest not_before
    last_seen: str | None = None  # latest not_after

    @property
    def wildcard_only(self) -> bool:
        return self.seen_wildcard and not self.seen_plain

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "wildcard_cert": self.seen_wildcard,
            "wildcard_only": self.wildcard_only,
            "cert_count": len(self.cert_ids),
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
            "issuers": sorted(self.issuers),
        }


def normalize_domain(domain: str) -> str:
    """Normalize a user-supplied target domain, raising ValueError if invalid."""
    d = domain.strip().lower().rstrip(".")
    if d.startswith("*."):
        d = d[2:]
    if "://" in d:
        d = urllib.parse.urlsplit(d).hostname or ""
    norm = normalize_name(d)
    if norm is None or norm[1] or "." not in norm[0]:
        raise ValueError(f"not a valid domain: {domain!r}")
    return norm[0]


def normalize_name(raw: str):
    """Return (hostname, is_wildcard) or None when raw is not a usable hostname.

    Lowercases, strips whitespace and the trailing root dot, converts IDNs to
    punycode, and recognises a leading "*." wildcard label. E-mail addresses,
    embedded wildcards and malformed labels are rejected.
    """
    s = raw.strip().lower().rstrip(".")
    if not s or "@" in s or " " in s or "/" in s or ":" in s:
        return None
    wildcard = False
    if s.startswith("*."):
        wildcard = True
        s = s[2:]
    if "*" in s:
        return None
    if not s.isascii():
        try:
            s = s.encode("idna").decode("ascii")
        except UnicodeError:
            return None
    labels = s.split(".")
    if len(s) > 253 or any(not _LABEL_RE.match(lbl) for lbl in labels):
        return None
    return s, wildcard


def in_scope(name: str, domain: str) -> bool:
    return name == domain or name.endswith("." + domain)


def _parse_ts(value):
    if not value or not isinstance(value, str):
        return None
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


def _issuer_org(issuer_name: str) -> str:
    """Pull a short readable issuer from an X.500 DN like 'C=US, O=Let's Encrypt, CN=R3'."""
    if not issuer_name:
        return ""
    parts = {}
    for chunk in re.split(r",\s*(?=[A-Za-z]+=)", issuer_name):
        if "=" in chunk:
            k, v = chunk.split("=", 1)
            parts[k.strip().upper()] = v.strip().strip('"')
    org = parts.get("O")
    cn = parts.get("CN")
    if org and cn:
        return f"{org} ({cn})"
    return org or cn or issuer_name


def parse_entries(entries, domain: str, current_only: bool = False, now=None) -> dict:
    """Turn crt.sh JSON entries into {hostname: Record}, scoped to domain.

    Each entry's ``name_value`` may hold several newline-separated names; the
    ``common_name`` is considered too. Wildcards are folded onto their base
    name and flagged. With current_only, certificates whose not_after is in the
    past are ignored.
    """
    if not isinstance(entries, list):
        raise CTError("unexpected CT response: expected a JSON list")
    now = now or datetime.now(timezone.utc)
    records: dict[str, Record] = {}
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        not_before = _parse_ts(entry.get("not_before"))
        not_after = _parse_ts(entry.get("not_after"))
        if current_only and not_after is not None and not_after < now:
            continue
        raw_names = set()
        for key in ("name_value", "common_name"):
            val = entry.get(key)
            if isinstance(val, str):
                raw_names.update(val.splitlines())
        cert_id = entry.get("id")
        issuer = _issuer_org(entry.get("issuer_name", ""))
        for raw in raw_names:
            norm = normalize_name(raw)
            if norm is None:
                continue
            name, wildcard = norm
            if not in_scope(name, domain):
                continue
            rec = records.get(name)
            if rec is None:
                rec = records[name] = Record(name)
            if wildcard:
                rec.seen_wildcard = True
            else:
                rec.seen_plain = True
            if cert_id is not None:
                rec.cert_ids.add(cert_id)
            if issuer:
                rec.issuers.add(issuer)
            if not_before is not None:
                nb = not_before.date().isoformat()
                if rec.first_seen is None or nb < rec.first_seen:
                    rec.first_seen = nb
            if not_after is not None:
                na = not_after.date().isoformat()
                if rec.last_seen is None or na > rec.last_seen:
                    rec.last_seen = na
    return records


def sort_names(names):
    """Sort hostnames by their reversed labels so siblings group together."""
    return sorted(names, key=lambda n: list(reversed(n.split("."))))


def build_url(domain: str, current_only: bool = False) -> str:
    params = {"q": f"%.{domain}", "output": "json"}
    if current_only:
        params["exclude"] = "expired"
    return CRTSH_URL + "?" + urllib.parse.urlencode(params)


def fetch_crtsh(domain: str, timeout: float = 60.0, retries: int = 3, current_only: bool = False):
    """Query crt.sh for every certificate matching *.domain. Returns the decoded JSON list."""
    url = build_url(domain, current_only)
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "application/json"})
    last_err = None
    for attempt in range(retries):
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                body = resp.read()
            text = body.decode("utf-8", errors="replace").strip()
            if not text:
                return []
            try:
                return json.loads(text)
            except json.JSONDecodeError as exc:
                last_err = CTError(f"crt.sh returned non-JSON data ({exc.msg})")
        except urllib.error.HTTPError as exc:
            last_err = CTError(f"crt.sh HTTP {exc.code}: {exc.reason}")
            if exc.code < 500 and exc.code != 429:
                break
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            reason = getattr(exc, "reason", exc)
            last_err = CTError(f"could not reach crt.sh: {reason}")
        if attempt + 1 < retries:
            time.sleep(2 ** attempt * 2)
    raise last_err or CTError("crt.sh query failed")


def load_json_file(path: str):
    try:
        with open(path, "r", encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, json.JSONDecodeError) as exc:
        raise CTError(f"cannot read {path}: {exc}") from exc
