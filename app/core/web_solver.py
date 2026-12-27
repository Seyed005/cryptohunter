"""Web CTF solver for HTML/HTTP artifacts and live CTF challenge URLs."""

import codecs
from collections import deque
from concurrent.futures import ThreadPoolExecutor
import http.client
import http.cookiejar
from html.parser import HTMLParser
import ipaddress
import re
import socket
import ssl
import urllib.error
import urllib.parse
import urllib.request

from app.attacks.bruteforce_attacks import bruteforce_hash
from app.attacks.hash_attacks import identify_hash
from app.attacks.web_attacks import (
    analyze_jwt,
    crack_flask_cookie,
    find_tokens_in_text,
)
from app.core.file_analyzer import analyze_string
from app.flagfinder.flag_finder import find_flags

_COMMENT_RE = re.compile(r"<!--(.*?)-->", re.DOTALL)
_TOKEN_CANDIDATE_RE = re.compile(r"[A-Za-z0-9+/=_%\\&#;:-]{8,}")
_MAX_RESPONSE_BYTES = 2_000_000
_MAX_CRAWL_PAGES = 50
_MAX_TIMEOUT = 60.0
_BINARY_MEDIA_PREFIXES = ("image/", "audio/", "video/", "font/")
_BINARY_MEDIA_TYPES = frozenset({
    "application/octet-stream",
    "application/pdf",
    "application/zip",
    "application/x-gzip",
    "application/gzip",
    "application/x-tar",
    "application/wasm",
})


def _decode_http_body(raw: bytes, headers: dict[str, str]) -> tuple[str, bool]:
    """Decode HTTP body using declared charset when textual; skip known binary media."""
    content_type = ""
    for k, v in headers.items():
        if k.lower() == "content-type":
            content_type = str(v)
            break

    media_type = content_type.split(";")[0].strip().lower()
    if media_type and (
        media_type.startswith(_BINARY_MEDIA_PREFIXES) or media_type in _BINARY_MEDIA_TYPES
    ):
        return "", True

    charset = "utf-8"
    if content_type:
        m_cs = re.search(r"charset\s*=\s*['\"]?([A-Za-z0-9._-]+)", content_type, re.IGNORECASE)
        if m_cs:
            cand = m_cs.group(1)
            try:
                codecs.lookup(cand)
                charset = cand
            except LookupError:
                charset = "utf-8"

    return raw.decode(charset, errors="replace"), False


def _is_disallowed_ip(ip_str: str) -> bool:
    try:
        ip_obj = ipaddress.ip_address(ip_str)
    except ValueError:
        return True
    mapped = getattr(ip_obj, "ipv4_mapped", None)
    if mapped is not None and _is_disallowed_ip(str(mapped)):
        return True
    return (
        not ip_obj.is_global
        or ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    )


def _default_port(parsed: urllib.parse.ParseResult) -> int:
    return parsed.port or (443 if parsed.scheme == "https" else 80)


def _resolve_and_validate(
    url: str,
    allow_private: bool = False,
) -> tuple[urllib.parse.ParseResult, list[tuple]]:
    """Resolve and validate URL scheme, hostname, and socket addresses once against SSRF."""
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in ("http", "https"):
        raise ValueError(f"Unsupported URL scheme: {parsed.scheme or 'none'}")
    if not parsed.hostname:
        raise ValueError("URL must include a hostname.")
    if parsed.username or parsed.password:
        raise ValueError("Embedded URL credentials are not permitted.")

    host = parsed.hostname
    lower_host = host.lower()
    if not allow_private and (
        lower_host == "localhost"
        or lower_host.endswith(".localhost")
        or lower_host == "metadata.google.internal"
    ):
        raise ValueError(f"Blocked private/metadata hostname: {host}")

    port = _default_port(parsed)
    try:
        addr_info = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise ValueError(f"Unable to resolve hostname {host}: {exc}") from exc

    if not addr_info:
        raise ValueError(f"No IP addresses resolved for hostname: {host}")

    if not allow_private:
        for _, _, _, _, sockaddr in addr_info:
            ip_str = sockaddr[0].split("%")[0]
            if _is_disallowed_ip(ip_str):
                raise ValueError(
                    f"Blocked non-global/private target IP {ip_str} for {host} "
                    "(pass allow_private=True / --allow-private for authorized local CTF servers)."
                )
    return parsed, addr_info


def validate_web_url(url: str, allow_private: bool = False) -> urllib.parse.ParseResult:
    """Validate URL scheme, hostname, and resolved IP addresses against SSRF."""
    parsed, _ = _resolve_and_validate(url, allow_private=allow_private)
    return parsed


def _make_pinned_create_connection(
    pinned_addrs: dict[tuple[str, int], list[tuple]],
    allow_private: bool = False,
):
    def _pinned_create_connection(
        address: tuple[str, int],
        timeout=socket._GLOBAL_DEFAULT_TIMEOUT,
        source_address=None,
    ) -> socket.socket:
        host, port = address
        addr_info = pinned_addrs.get((host, port))
        if addr_info is None:
            if not allow_private:
                raise ValueError(f"Refusing unpinned connection to {host}:{port}.")
            addr_info = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)

        last_err: OSError | None = None
        for af, socktype, proto, _, sa in addr_info:
            ip_str = sa[0].split("%")[0]
            if not allow_private and _is_disallowed_ip(ip_str):
                raise ValueError(f"Blocked connection to disallowed IP {ip_str}.")
            sock: socket.socket | None = None
            try:
                sock = socket.socket(af, socktype, proto)
                if timeout is not socket._GLOBAL_DEFAULT_TIMEOUT:
                    sock.settimeout(timeout)
                if source_address:
                    sock.bind(source_address)
                sock.connect(sa)
                return sock
            except OSError as err:
                last_err = err
                if sock is not None:
                    sock.close()

        if last_err is not None:
            raise last_err
        raise OSError(f"Unable to connect to pinned addresses for {host}:{port}")

    return _pinned_create_connection


class _PinnedHTTPHandler(urllib.request.HTTPHandler):
    def __init__(self, pinned_create_connection, debuglevel: int = 0) -> None:
        super().__init__(debuglevel=debuglevel)
        self._pinned_create_connection = pinned_create_connection

    def http_open(self, req):
        pinned_fn = self._pinned_create_connection

        class _PinnedHTTPConnection(http.client.HTTPConnection):
            def __init__(self, *args, **kwargs):
                super().__init__(*args, **kwargs)
                self._create_connection = pinned_fn

        return self.do_open(_PinnedHTTPConnection, req)


class _PinnedHTTPSHandler(urllib.request.HTTPSHandler):
    def __init__(self, pinned_create_connection, debuglevel: int = 0, context=None, check_hostname=None) -> None:
        super().__init__(debuglevel=debuglevel, context=context, check_hostname=check_hostname)
        self._pinned_create_connection = pinned_create_connection

    def https_open(self, req):
        pinned_fn = self._pinned_create_connection

        class _PinnedHTTPSConnection(http.client.HTTPSConnection):
            def __init__(self, *args, **kwargs):
                super().__init__(*args, **kwargs)
                self._create_connection = pinned_fn

        return self.do_open(_PinnedHTTPSConnection, req, context=self._context)


class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    def __init__(
        self,
        allow_private: bool = False,
        pinned_addrs: dict[tuple[str, int], list[tuple]] | None = None,
    ) -> None:
        self.allow_private = allow_private
        self.pinned_addrs = pinned_addrs if pinned_addrs is not None else {}

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        parsed_new, new_addrs = _resolve_and_validate(newurl, allow_private=self.allow_private)
        if parsed_new.hostname:
            self.pinned_addrs[(parsed_new.hostname, _default_port(parsed_new))] = new_addrs
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _build_safe_opener(
    pinned_addrs: dict[tuple[str, int], list[tuple]],
    allow_private: bool = False,
    cookie_jar: http.cookiejar.CookieJar | None = None,
    ssl_context: ssl.SSLContext | None = None,
) -> urllib.request.OpenerDirector:
    pinned_fn = _make_pinned_create_connection(pinned_addrs, allow_private=allow_private)
    handlers: list[urllib.request.BaseHandler] = [
        urllib.request.ProxyHandler({}),
        _PinnedHTTPHandler(pinned_fn),
        _PinnedHTTPSHandler(pinned_fn, context=ssl_context),
        _SafeRedirectHandler(allow_private=allow_private, pinned_addrs=pinned_addrs),
    ]
    if cookie_jar is not None:
        handlers.append(urllib.request.HTTPCookieProcessor(cookie_jar))
    return urllib.request.build_opener(*handlers)


class _HTMLArtifactParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.hidden_values: list[str] = []
        self.comments: list[str] = []
        self.links: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr_map = dict(attrs)
        if tag == "input" and (attr_map.get("type") or "").lower() == "hidden":
            val = attr_map.get("value")
            if val:
                self.hidden_values.append(val)
        for key in ("href", "src", "action"):
            if attr_map.get(key):
                self.links.append(attr_map[key] or "")

    def handle_comment(self, data: str) -> None:
        cleaned = data.strip()
        if cleaned:
            self.comments.append(cleaned)


def _parse_html_artifacts(text: str) -> _HTMLArtifactParser:
    """Parse HTML comments, hidden fields, and links safely from untrusted markup."""
    parser = _HTMLArtifactParser()
    if isinstance(text, str):
        try:
            parser.feed(text)
            parser.close()
        except (ValueError, TypeError, AssertionError):
            pass
    return parser


def extract_web_candidates(text: str) -> list[str]:
    """Extract comments, hidden form values, query values, and encoded blobs from web content."""
    parser = _parse_html_artifacts(text)

    candidates: list[str] = []
    seen: set[str] = set()

    def _add(val: str) -> None:
        s = val.strip()
        if len(s) >= 4 and s not in seen:
            seen.add(s)
            candidates.append(s)

    for comment in parser.comments:
        _add(comment)
    for match in _COMMENT_RE.findall(text):
        _add(match)
    for val in parser.hidden_values:
        _add(val)

    for link in parser.links:
        parsed = urllib.parse.urlparse(link)
        if parsed.query:
            for _, vals in urllib.parse.parse_qs(parsed.query).items():
                for v in vals:
                    _add(v)

    # Extract embedded encoded blobs (Base64, Hex, URL-encoded, HTML entities, hashes).
    for match in _TOKEN_CANDIDATE_RE.findall(text):
        if any(c in match for c in ("=", "%", "\\x", "\\u", "&#", "_")) or len(match) >= 12:
            _add(match)

    return candidates[:80]


def solve_web_content(
    content: str,
    headers: dict[str, str] | None = None,
    wordlist: list[str] | None = None,
    flag_format: str | None = None,
) -> dict:
    """Analyze HTTP headers, cookies, HTML/JS body, JWTs, and embedded encodings for flags."""
    combined_chunks = [content]
    if headers:
        for k, v in headers.items():
            combined_chunks.append(f"{k}: {v}")
    full_text = "\n".join(combined_chunks)

    discovered_flags: list[str] = []
    findings: list[dict] = []

    def _add_flags(flags: list[str]) -> None:
        for fl in flags:
            if fl not in discovered_flags:
                discovered_flags.append(fl)

    # 1. Direct flag scan across body and headers.
    _add_flags(find_flags(full_text, flag_format=flag_format))

    # 2. JWT & Flask cookie extraction and cracking.
    tokens = find_tokens_in_text(full_text)
    for jwt_tok in tokens["jwts"]:
        jwt_res = analyze_jwt(jwt_tok, wordlist=wordlist, flag_format=flag_format)
        findings.append({"type": "jwt", "token": jwt_tok, **jwt_res})
        _add_flags(jwt_res.get("flags", []))

    for cookie_tok in tokens["flask_cookies"]:
        flask_res = crack_flask_cookie(cookie_tok, wordlist=wordlist, flag_format=flag_format)
        findings.append({"type": "flask_cookie", "token": cookie_tok, **flask_res})
        _add_flags(flask_res.get("flags", []))

    # 3. Extract encoded web blobs & analyze in parallel.
    candidates = extract_web_candidates(full_text)

    def _process_candidate(cand: str) -> dict | None:
        res_flags = find_flags(cand, flag_format=flag_format)
        if res_flags:
            return {"type": "direct", "source": cand, "flags": res_flags}

        if identify_hash(cand) and len(cand) in (32, 40, 56, 64, 96, 128):
            cracked = bruteforce_hash(cand, wordlist=wordlist)
            if cracked.get("cracked"):
                return {"type": "hash", "source": cand, **cracked, "flags": find_flags(cracked["plaintext"], flag_format=flag_format)}

        try:
            solved = analyze_string(cand, max_depth=4, top_k=3, max_nodes=60, flag_format=flag_format)
            if solved["flags"] or solved["layers"]:
                return {"type": "encoding_chain", **solved}
        except ValueError:
            pass
        return None

    with ThreadPoolExecutor(max_workers=4) as pool:
        for item in pool.map(_process_candidate, candidates):
            if item is not None:
                findings.append(item)
                _add_flags(item.get("flags", []))

    return {
        "candidates_analyzed": len(candidates),
        "jwts_found": len(tokens["jwts"]),
        "flask_cookies_found": len(tokens["flask_cookies"]),
        "findings": findings,
        "flags_found": discovered_flags,
    }


def solve_web_url(
    url: str,
    timeout: float = 8.0,
    wordlist: list[str] | None = None,
    flag_format: str | None = None,
    extra_headers: dict[str, str] | None = None,
    allow_private: bool = False,
    ssl_context: ssl.SSLContext | None = None,
) -> dict:
    """Fetch a CTF challenge URL (plus /robots.txt) and solve all web/crypto artifacts."""
    if not (0.1 <= timeout <= _MAX_TIMEOUT):
        raise ValueError(f"Timeout must be between 0.1 and {_MAX_TIMEOUT} seconds.")

    parsed, addr_info = _resolve_and_validate(url, allow_private=allow_private)
    pinned_addrs: dict[tuple[str, int], list[tuple]] = {
        (parsed.hostname or "", _default_port(parsed)): addr_info,
    }
    opener = _build_safe_opener(
        pinned_addrs,
        allow_private=allow_private,
        ssl_context=ssl_context,
    )

    req_headers = {"User-Agent": "CryptoHunter-CTF/3.0"}
    if extra_headers:
        for k, v in extra_headers.items():
            if "\r" in str(k) or "\n" in str(k) or "\r" in str(v) or "\n" in str(v):
                raise ValueError("Invalid CRLF in HTTP header.")
        req_headers.update(extra_headers)

    req = urllib.request.Request(url, headers=req_headers)
    try:
        with opener.open(req, timeout=timeout) as resp:
            status = resp.status
            resp_headers = {k: v for k, v in resp.headers.items()}
            body, skipped_binary = _decode_http_body(resp.read(_MAX_RESPONSE_BYTES), resp_headers)
    except urllib.error.HTTPError as err:
        status = err.code
        resp_headers = {k: v for k, v in err.headers.items()} if err.headers else {}
        body, skipped_binary = _decode_http_body(err.read(_MAX_RESPONSE_BYTES), resp_headers)

    # Optionally check /robots.txt for common CTF hints.
    robots_body = ""
    base = f"{parsed.scheme}://{parsed.netloc}/robots.txt"
    if url.rstrip("/") != base.rstrip("/"):
        try:
            r_req = urllib.request.Request(base, headers=req_headers)
            with opener.open(r_req, timeout=min(timeout, 3.0)) as r_resp:
                if r_resp.status == 200:
                    r_headers = {k: v for k, v in r_resp.headers.items()}
                    r_text, r_binary = _decode_http_body(r_resp.read(100_000), r_headers)
                    if not r_binary:
                        robots_body = r_text
        except (urllib.error.URLError, TimeoutError, ValueError):
            pass

    combined_body = body + ("\n" + robots_body if robots_body else "")
    analysis = solve_web_content(
        combined_body,
        headers=resp_headers,
        wordlist=wordlist,
        flag_format=flag_format,
    )
    return {
        "url": url,
        "status": status,
        "headers": resp_headers,
        "robots_checked": bool(robots_body),
        "skipped_binary_content": skipped_binary,
        **analysis,
    }


def crawl_web_url(
    start_url: str,
    max_pages: int = 8,
    timeout: float = 8.0,
    wordlist: list[str] | None = None,
    flag_format: str | None = None,
    extra_headers: dict[str, str] | None = None,
    allow_private: bool = False,
    ssl_context: ssl.SSLContext | None = None,
) -> dict:
    """
    Crawl same-origin links with session cookie persistence, analyzing every
    discovered page, script, header, cookie, and robots.txt for flags.
    """
    if max_pages < 1 or max_pages > _MAX_CRAWL_PAGES:
        raise ValueError(f"max_pages must be between 1 and {_MAX_CRAWL_PAGES}.")
    if not (0.1 <= timeout <= _MAX_TIMEOUT):
        raise ValueError(f"Timeout must be between 0.1 and {_MAX_TIMEOUT} seconds.")

    parsed_start, start_addrs = _resolve_and_validate(start_url, allow_private=allow_private)
    pinned_addrs: dict[tuple[str, int], list[tuple]] = {
        (parsed_start.hostname or "", _default_port(parsed_start)): start_addrs,
    }

    jar = http.cookiejar.CookieJar()
    opener = _build_safe_opener(
        pinned_addrs,
        allow_private=allow_private,
        cookie_jar=jar,
        ssl_context=ssl_context,
    )

    req_headers = {"User-Agent": "CryptoHunter-CTF/3.0"}
    if extra_headers:
        for k, v in extra_headers.items():
            if "\r" in str(k) or "\n" in str(k) or "\r" in str(v) or "\n" in str(v):
                raise ValueError("Invalid CRLF in HTTP header.")
        req_headers.update(extra_headers)

    origin = f"{parsed_start.scheme}://{parsed_start.netloc}"
    queue = deque([start_url, urllib.parse.urljoin(origin, "/robots.txt")])
    visited: set[str] = set()
    page_reports: list[dict] = []
    discovered_flags: list[str] = []
    blocked_urls: list[dict[str, str]] = []

    while queue and len(visited) < max_pages:
        url = queue.popleft()
        if url in visited:
            continue
        visited.add(url)

        parsed_cur = urllib.parse.urlparse(url)
        cur_key = (parsed_cur.hostname or "", _default_port(parsed_cur))
        req = urllib.request.Request(url, headers=req_headers)
        try:
            if cur_key not in pinned_addrs:
                _, cur_addrs = _resolve_and_validate(url, allow_private=allow_private)
                pinned_addrs[cur_key] = cur_addrs
            with opener.open(req, timeout=timeout) as resp:
                status = resp.status
                headers = {k: v for k, v in resp.headers.items()}
                body, skipped_binary = _decode_http_body(resp.read(_MAX_RESPONSE_BYTES), headers)
        except urllib.error.HTTPError as err:
            status = err.code
            headers = {k: v for k, v in err.headers.items()} if err.headers else {}
            body, skipped_binary = _decode_http_body(err.read(_MAX_RESPONSE_BYTES), headers)
        except ValueError as err:
            if url == start_url:
                raise
            blocked_urls.append({"url": url, "reason": str(err)})
            continue
        except (urllib.error.URLError, TimeoutError):
            continue

        res = solve_web_content(body, headers=headers, wordlist=wordlist, flag_format=flag_format)
        for fl in res["flags_found"]:
            if fl not in discovered_flags:
                discovered_flags.append(fl)

        page_reports.append({
            "url": url,
            "status": status,
            "skipped_binary_content": skipped_binary,
            "flags_found": res["flags_found"],
            "jwts_found": res["jwts_found"],
            "flask_cookies_found": res["flask_cookies_found"],
        })

        # Queue discovered same-origin links when the response body is textual.
        if not skipped_binary:
            parser = _parse_html_artifacts(body)
            for link in parser.links:
                abs_url = urllib.parse.urljoin(url, link).split("#")[0]
                p_link = urllib.parse.urlparse(abs_url)
                if p_link.netloc == parsed_start.netloc and p_link.scheme in ("http", "https") and abs_url not in visited:
                    queue.append(abs_url)

    return {
        "start_url": start_url,
        "pages_crawled": len(page_reports),
        "cookies_collected": [c.name for c in jar],
        "page_reports": page_reports,
        "blocked_urls": blocked_urls,
        "blocked_count": len(blocked_urls),
        "flags_found": discovered_flags,
    }
