"""Safe, passive HTTP request execution and response metadata extraction."""

from __future__ import annotations

import logging
from dataclasses import dataclass, field

import requests
from requests.exceptions import (
    ConnectTimeout,
    ReadTimeout,
    RequestException,
    SSLError as RequestsSSLError,
    Timeout,
)

logger = logging.getLogger(__name__)

DEFAULT_TIMEOUT = 10.0
DEFAULT_USER_AGENT = (
    "HTTP-Security-Auditor/1.0 (+passive configuration assessment)"
)


class HTTPFetchError(RuntimeError):
    """Raised when an HTTP request fails due to network, timeout, or TLS errors."""

    def __init__(self, message: str, *, is_tls_error: bool = False, is_timeout: bool = False) -> None:
        super().__init__(message)
        self.is_tls_error = is_tls_error
        self.is_timeout = is_timeout


@dataclass
class HTTPResponseData:
    """Normalized, safe snapshot of an HTTP response without retaining body content."""

    url: str
    status_code: int
    reason: str
    headers: dict[str, str]
    raw_headers: list[tuple[str, str]] = field(default_factory=list)
    http_version: str | None = None

    def get_header(self, name: str) -> str | None:
        """Case-insensitive single header lookup."""
        target = name.lower()
        for key, value in self.headers.items():
            if key.lower() == target:
                return value
        return None

    def get_all_headers(self, name: str) -> list[str]:
        """Case-insensitive lookup returning all occurrences of a header."""
        target = name.lower()
        if self.raw_headers:
            values = [val for key, val in self.raw_headers if key.lower() == target]
            if values:
                return values
        single = self.get_header(name)
        return [single] if single is not None else []


def create_session(user_agent: str = DEFAULT_USER_AGENT) -> requests.Session:
    """Create a hardened Requests session for passive auditing.

    Disables environment proxy inheritance (``trust_env=False``) so local proxy
    settings cannot unexpectedly bypass SSRF protections, and always keeps TLS
    certificate verification enabled.
    """
    session = requests.Session()
    session.trust_env = False
    session.verify = True
    session.headers.update(
        {
            "User-Agent": user_agent,
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Encoding": "gzip, deflate",
            "Connection": "close",
        }
    )
    return session


def _extract_raw_headers(response: requests.Response) -> list[tuple[str, str]]:
    """Preserve duplicate headers (e.g. Set-Cookie, CSP) from urllib3 raw headers."""
    raw = getattr(response, "raw", None)
    raw_headers = getattr(raw, "headers", None)
    if raw_headers is not None:
        # urllib3 HTTPHeaderDict implements items() preserving duplicates.
        if hasattr(raw_headers, "getlist"):
            pairs: list[tuple[str, str]] = []
            seen_keys: set[str] = set()
            for key in raw_headers.keys():
                key_lower = key.lower()
                if key_lower in seen_keys:
                    continue
                seen_keys.add(key_lower)
                for value in raw_headers.getlist(key):
                    pairs.append((key, value))
            return pairs
        if hasattr(raw_headers, "items"):
            return [(str(k), str(v)) for k, v in raw_headers.items()]
    return [(str(k), str(v)) for k, v in response.headers.items()]


def _extract_http_version(response: requests.Response) -> str | None:
    """Convert urllib3 raw HTTP version integer (10/11/20) to string."""
    raw = getattr(response, "raw", None)
    version = getattr(raw, "version", None)
    mapping = {10: "HTTP/1.0", 11: "HTTP/1.1", 20: "HTTP/2"}
    if isinstance(version, int):
        return mapping.get(version)
    return None


def fetch_single(
    session: requests.Session,
    url: str,
    *,
    timeout: float = DEFAULT_TIMEOUT,
) -> HTTPResponseData:
    """Perform a single passive GET request without following redirects.

    Uses ``stream=True`` and closes immediately after reading headers so remote
    response bodies are never downloaded in bulk or executed.
    """
    logger.debug("Sending HTTP GET %s (timeout=%.1fs, allow_redirects=False)", url, timeout)
    response: requests.Response | None = None
    try:
        response = session.get(
            url,
            timeout=timeout,
            allow_redirects=False,
            verify=True,
            stream=True,
        )
        raw_headers = _extract_raw_headers(response)
        header_map = {str(k): str(v) for k, v in response.headers.items()}
        http_version = _extract_http_version(response)
        logger.debug(
            "Received %d %s from %s (%d header entries)",
            response.status_code,
            response.reason or "",
            url,
            len(raw_headers),
        )
        return HTTPResponseData(
            url=url,
            status_code=response.status_code,
            reason=str(response.reason or ""),
            headers=header_map,
            raw_headers=raw_headers,
            http_version=http_version,
        )
    except RequestsSSLError as exc:
        logger.warning("TLS verification error during HTTP request to %s: %s", url, exc)
        raise HTTPFetchError(
            f"TLS verification failed while connecting to {url}: {exc}",
            is_tls_error=True,
        ) from exc
    except (ConnectTimeout, ReadTimeout, Timeout) as exc:
        logger.warning("Request timed out for %s after %.1fs: %s", url, timeout, exc)
        raise HTTPFetchError(
            f"Connection timed out while requesting {url} (timeout={timeout}s).",
            is_timeout=True,
        ) from exc
    except requests.exceptions.ConnectionError as exc:
        logger.warning("Connection error for %s: %s", url, exc)
        raise HTTPFetchError(
            f"Failed to connect to {url}: {exc}",
        ) from exc
    except RequestException as exc:
        logger.warning("Unexpected HTTP error for %s: %s", url, exc)
        raise HTTPFetchError(
            f"HTTP request error for {url}: {exc}",
        ) from exc
    finally:
        if response is not None:
            response.close()
