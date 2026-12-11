"""Deterministic URL canonicalisation and registrable-domain extraction.

No network requests are made. On Linux, libpsl's bundled public suffix data is
used when available; a conservative common multi-label suffix fallback keeps
behaviour deterministic on platforms without libpsl.
"""
from __future__ import annotations
import base64
import ctypes
import ctypes.util
import json
import re
from urllib.parse import urlsplit, urlunsplit, parse_qsl

_MULTI_LABEL_SUFFIXES = {
    "ac.uk", "co.uk", "gov.uk", "org.uk", "com.au", "net.au", "org.au",
    "co.nz", "com.br", "com.cn", "com.sg", "co.in", "firm.in", "net.in",
    "org.in", "gen.in", "ind.in", "co.jp", "ne.jp", "or.jp", "com.mx",
}
_PSL = None
_PSL_TRIED = False


def registrable_domain(host: str) -> str:
    host = (host or "").strip().strip(".").lower()
    if not host:
        return ""
    try:
        import ipaddress
        ipaddress.ip_address(host)
        return host
    except ValueError:
        pass
    global _PSL, _PSL_TRIED
    if not _PSL_TRIED:
        _PSL_TRIED = True
        libname = ctypes.util.find_library("psl")
        if libname:
            try:
                lib = ctypes.CDLL(libname)
                lib.psl_builtin.restype = ctypes.c_void_p
                lib.psl_registrable_domain.argtypes = [ctypes.c_void_p, ctypes.c_char_p]
                lib.psl_registrable_domain.restype = ctypes.c_char_p
                _PSL = (lib, lib.psl_builtin())
            except Exception:
                _PSL = None
    if _PSL:
        try:
            result = _PSL[0].psl_registrable_domain(_PSL[1], host.encode("idna"))
            if result:
                return result.decode("ascii", "replace")
        except Exception:
            pass
    labels = host.split(".")
    if len(labels) <= 2:
        return host
    suffix2 = ".".join(labels[-2:])
    return ".".join(labels[-3:]) if suffix2 in _MULTI_LABEL_SUFFIXES else suffix2


def _path_pattern(path: str) -> str:
    parts = [p for p in (path or "/").split("/") if p]
    normal = []
    for part in parts:
        if len(part) >= 24 or re.fullmatch(r"[A-Za-z0-9_-]{16,}", part):
            normal.append(":token")
        elif re.fullmatch(r"\d+", part):
            normal.append(":id")
        else:
            normal.append(part.lower())
    return "/" + "/".join(normal)


def canonicalize_url(url: str) -> dict:
    raw = str(url or "").strip()
    parsed = urlsplit(raw)
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").rstrip(".").lower()
    if scheme not in {"http", "https"} or not host:
        return {"url": raw, "valid": False, "host": host, "registrable_domain": registrable_domain(host)}
    try:
        port = parsed.port
    except ValueError:
        port = None
    netloc = host
    if ":" in host and not host.startswith("["):
        netloc = f"[{host}]"
    if port and not ((scheme == "http" and port == 80) or (scheme == "https" and port == 443)):
        netloc = f"{netloc}:{port}"
    canonical = urlunsplit((scheme, netloc, parsed.path or "/", parsed.query, ""))
    return {
        "url": canonical,
        "valid": True,
        "scheme": scheme,
        "host": host,
        "registrable_domain": registrable_domain(host),
        "path_pattern": _path_pattern(parsed.path),
        "query_keys": sorted({k.lower() for k, _ in parse_qsl(parsed.query, keep_blank_values=True)}),
    }


def classify_tracker(url: str) -> dict:
    item = canonicalize_url(url)
    host = item.get("host", "")
    raw_path = urlsplit(str(url)).path
    path = raw_path.lower()
    query = urlsplit(str(url)).query.lower()
    token = next((p for p in raw_path.split("/") if len(p) >= 20), "")
    decoded_keys = []
    decoded_json = False
    if token:
        padded = token + "=" * (-len(token) % 4)
        try:
            decoded = base64.urlsafe_b64decode(padded.encode("ascii"))
            obj = json.loads(decoded.decode("utf-8"))
            if isinstance(obj, dict):
                decoded_keys = sorted(str(k)[:64] for k in obj.keys())
                decoded_json = True
        except Exception:
            pass
    is_tracker = bool(
        re.search(r"(^|\.)(click|links|track|tracking|email|em\d+)\.", host)
        or re.search(r"/(e/c|track|click|redirect|r)/", path)
        or re.search(r"(?:^|&)(?:utm_[^=]+|mc_[^=]+)=", query)
        or decoded_json
    )
    return {"classification": "TRACKING_REDIRECT" if is_tracker else "LINK",
            "decoded_token_json": decoded_json, "decoded_token_keys": decoded_keys}
