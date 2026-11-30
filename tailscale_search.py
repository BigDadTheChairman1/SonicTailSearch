#!/usr/bin/env python3
"""
SonicTailSearch — Tailscale Private Search Engine (Single-File Edition)
========================================================================
A zero-telemetry, self-hosted search engine built with Python's standard library.
Designed to bind exclusively to your Tailscale network interface (100.x.y.z / tailscale0)
so queries stay inside your encrypted WireGuard mesh and never touch external logs.

Features:
- Automatic Tailscale IP detection (via `tailscale ip -4`) with localhost fallback
- SQLite FTS5 inverted index with BM25 relevance ranking & snippet highlighting
- Built-in polite web crawler + local Markdown/Text folder indexer
- Live web search, fetched by this node (DuckDuckGo, Bing fallback) — opt-in per
  search, results are never stored in the private index and never logged
- Bang shortcuts (!law, !culture, !web, !docs) & instant JSON API
- Modern, responsive dark/light adaptive web UI with zero external dependencies
"""

import ast
import base64
import html
import http.server
import json
import operator
import os
import re
import ipaddress
import secrets
import socket
import socketserver
import sqlite3
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from html.parser import HTMLParser
from typing import Dict, List, Optional, Tuple


# ==============================================================================
# 1. CONFIGURATION & TAILSCALE NETWORK DETECTION
# ==============================================================================

DB_PATH = os.environ.get("SEARCH_DB_PATH", "tailscale_search.db")


def _load_access_token() -> str:
    """Optional access token: SEARCH_TOKEN env var, or a token.txt file
    sitting next to this script (one line, a word you invent). When set,
    every API call must present it. Never commit token.txt anywhere."""
    env = os.environ.get("SEARCH_TOKEN", "").strip()
    if env:
        return env
    try:
        path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "token.txt")
        with open(path, encoding="utf-8") as fh:
            return fh.read().strip()
    except Exception:
        return ""


ACCESS_TOKEN = _load_access_token()
DEFAULT_PORT = int(os.environ.get("SEARCH_PORT", "8088"))
USER_AGENT = "SonicTailSearchBot/1.0 (+internal-mesh)"


def detect_tailscale_ip() -> Optional[str]:
    """
    Attempts to detect the local node's Tailscale IPv4 address (100.64.0.0/10)
    by querying the Tailscale CLI. Returns None if Tailscale CLI is unavailable.
    """
    try:
        output = subprocess.check_output(
            ["tailscale", "ip", "-4"],
            stderr=subprocess.DEVNULL,
            timeout=2.0,
        )
        ip_str = output.decode("utf-8").strip().splitlines()[0].strip()
        # Validate IPv4 format
        socket.inet_aton(ip_str)
        return ip_str
    except Exception:
        return None


def get_bind_host() -> Tuple[str, bool]:
    """
    Determines the safest bind address.
    Priority:
      1. SEARCH_BIND_HOST environment variable
      2. Detected Tailscale IPv4 address (e.g., 100.x.y.z)
      3. 127.0.0.1 (localhost fallback so it never accidentally exposes to 0.0.0.0)
    """
    env_host = os.environ.get("SEARCH_BIND_HOST", "").strip()
    if env_host:
        return env_host, env_host.startswith("100.")

    ts_ip = detect_tailscale_ip()
    if ts_ip:
        return ts_ip, True

    return "127.0.0.1", False


# ==============================================================================
# 2. HTML CONTENT EXTRACTOR & WEB CRAWLER
# ==============================================================================

class CleanHTMLParser(HTMLParser):
    """
    Lightweight HTML parser that extracts clean readable text, page title,
    meta description, and outgoing same-domain links while ignoring scripts/styles.
    """

    SKIP_TAGS = {"script", "style", "noscript", "svg", "nav", "footer", "header"}

    def __init__(self, base_url: str):
        super().__init__()
        self.base_url = base_url
        self.in_title = False
        self.skip_depth = 0
        self.title_parts: List[str] = []
        self.text_parts: List[str] = []
        self.description: str = ""
        self.links: List[str] = []

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        tag_lower = tag.lower()
        attr_dict = dict(attrs)

        if tag_lower in self.SKIP_TAGS:
            self.skip_depth += 1
            return

        if tag_lower == "title":
            self.in_title = True

        elif tag_lower == "meta":
            name = (attr_dict.get("name") or attr_dict.get("property") or "").lower()
            content = (attr_dict.get("content") or "").strip()
            if name in ("description", "og:description") and content and not self.description:
                self.description = content

        elif tag_lower == "a" and self.skip_depth == 0:
            href = (attr_dict.get("href") or "").strip()
            if href and not href.startswith(("#", "mailto:", "javascript:", "tel:")):
                resolved = urllib.parse.urljoin(self.base_url, href)
                # Strip URL fragments
                resolved = resolved.split("#")[0]
                if resolved.startswith(("http://", "https://")):
                    self.links.append(resolved)

    def handle_endtag(self, tag: str) -> None:
        tag_lower = tag.lower()
        if tag_lower in self.SKIP_TAGS and self.skip_depth > 0:
            self.skip_depth -= 1
        elif tag_lower == "title":
            self.in_title = False

    def handle_data(self, data: str) -> None:
        if self.skip_depth > 0:
            return
        cleaned = re.sub(r"\s+", " ", data).strip()
        if not cleaned:
            return
        if self.in_title:
            self.title_parts.append(cleaned)
        else:
            self.text_parts.append(cleaned)

    def get_result(self) -> Dict[str, object]:
        title = " ".join(self.title_parts).strip() or self.base_url
        body = " ".join(self.text_parts).strip()
        summary = self.description or (body[:240] + ("..." if len(body) > 240 else ""))
        return {
            "title": title,
            "summary": summary,
            "body": body,
            "links": list(dict.fromkeys(self.links)),
        }


_BLOCKED_NETS = [
    ipaddress.ip_network(n)
    for n in (
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "0.0.0.0/8",
        "::1/128",
        "fe80::/10",
        "fc00::/7",
    )
]


def _fetch_blocked(url: str) -> bool:
    """SSRF guard: refuse fetches to LAN/private addresses, so crawl and
    save can't be aimed at the home network (router admin pages, other
    devices). Public sites and the Tailscale range stay allowed."""
    try:
        host = urllib.parse.urlparse(url).hostname or ""
        infos = socket.getaddrinfo(host, None)
    except Exception:
        return True
    for info in infos:
        try:
            ip = ipaddress.ip_address(info[4][0])
        except Exception:
            continue
        if ip in ipaddress.ip_network("100.64.0.0/10"):
            continue
        if any(ip in net for net in _BLOCKED_NETS):
            return True
    return False


def fetch_and_parse_url(url: str, timeout: float = 8.0) -> Optional[Dict[str, object]]:
    """Fetches an HTTP/HTTPS page and extracts title, summary, text, and links."""
    if _fetch_blocked(url):
        return None
    try:
        req = urllib.request.Request(
            url,
            headers={
                "User-Agent": USER_AGENT,
                "Accept": "text/html,application/xhtml+xml,text/plain;q=0.9,*/*;q=0.8",
            },
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            content_type = resp.headers.get("Content-Type", "")
            if "text/html" not in content_type and "text/plain" not in content_type:
                return None
            raw_bytes = resp.read(1_500_000)  # Cap at 1.5 MB per page
            charset = resp.headers.get_content_charset() or "utf-8"
            decoded = raw_bytes.decode(charset, errors="replace")

            if "text/plain" in content_type:
                lines = [ln.strip() for ln in decoded.splitlines() if ln.strip()]
                title = lines[0][:120] if lines else url
                body = " ".join(lines)
                return {
                    "title": title,
                    "summary": body[:240],
                    "body": body,
                    "links": [],
                }

            parser = CleanHTMLParser(url)
            parser.feed(decoded)
            return parser.get_result()
    except Exception:
        return None


# ==============================================================================
# 3. SQLITE FTS5 SEARCH ENGINE & BM25 RANKER
# ==============================================================================

class SearchDatabase:
    """
    Thread-safe SQLite FTS5 storage engine using BM25 ranking
    (title weighted 5.0x, summary 2.5x, body 1.0x, category 2.0x).
    """

    def __init__(self, db_path: str):
        self.db_path = db_path
        self._lock = threading.Lock()
        self._init_schema()
        self._seed_initial_docs_if_empty()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_schema(self) -> None:
        with self._lock, self._connect() as conn:
            conn.executescript(
                """
                PRAGMA journal_mode=WAL;

                CREATE TABLE IF NOT EXISTS documents (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    url TEXT UNIQUE NOT NULL,
                    title TEXT NOT NULL,
                    summary TEXT NOT NULL,
                    body TEXT NOT NULL,
                    category TEXT NOT NULL DEFAULT 'web',
                    indexed_at TEXT NOT NULL
                );

                CREATE VIRTUAL TABLE IF NOT EXISTS documents_fts USING fts5(
                    title,
                    summary,
                    body,
                    category,
                    content='documents',
                    content_rowid='id',
                    tokenize='unicode61 remove_diacritics 0'
                );

                CREATE TRIGGER IF NOT EXISTS docs_ai AFTER INSERT ON documents BEGIN
                    INSERT INTO documents_fts(rowid, title, summary, body, category)
                    VALUES (new.id, new.title, new.summary, new.body, new.category);
                END;

                CREATE TRIGGER IF NOT EXISTS docs_ad AFTER DELETE ON documents BEGIN
                    INSERT INTO documents_fts(documents_fts, rowid, title, summary, body, category)
                    VALUES ('delete', old.id, old.title, old.summary, old.body, old.category);
                END;

                CREATE TRIGGER IF NOT EXISTS docs_au AFTER UPDATE ON documents BEGIN
                    INSERT INTO documents_fts(documents_fts, rowid, title, summary, body, category)
                    VALUES ('delete', old.id, old.title, old.summary, old.body, old.category);
                    INSERT INTO documents_fts(rowid, title, summary, body, category)
                    VALUES (new.id, new.title, new.summary, new.body, new.category);
                END;
                """
            )

    def upsert_document(
        self, url: str, title: str, summary: str, body: str, category: str = "web"
    ) -> None:
        now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO documents (url, title, summary, body, category, indexed_at)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(url) DO UPDATE SET
                    title=excluded.title,
                    summary=excluded.summary,
                    body=excluded.body,
                    category=excluded.category,
                    indexed_at=excluded.indexed_at
                """,
                (url, title, summary, body, category, now_iso),
            )

    def _seed_initial_docs_if_empty(self) -> None:
        with self._lock, self._connect() as conn:
            count = conn.execute("SELECT COUNT(*) FROM documents").fetchone()[0]
            if count > 0:
                return

        starter_docs = [
            (
                "internal://tailscale-mesh-guide",
                "Tailscale Mesh Search Architecture & Zero-Leak Setup",
                "How your private search engine binds strictly to your 100.x.y.z Tailscale interface and MagicDNS.",
                "This search engine binds directly to your Tailscale WireGuard interface (100.x.y.z). "
                "Traffic between your laptop, phone, and server stays end-to-end encrypted without "
                "exposing ports to the public internet. Enable MagicDNS in your Tailscale admin console "
                "to access this node by hostname across all devices.",
                "docs",
            ),
            (
                "https://supreme.justia.com/cases/federal/us/426/373/",
                "Bryan v. Itasca County, 426 U.S. 373 (1976) — Public Law 280 Taxation",
                "Supreme Court holding that Public Law 280 does not grant states general civil regulatory or taxing power on reservation trust land.",
                "In Bryan v. Itasca County, the U.S. Supreme Court held that 28 U.S.C. 1360 (Public Law 280) "
                "granted states civil adjudicatory jurisdiction over private civil causes of action, "
                "not general regulatory or personal property taxation authority over tribal members on trust lands.",
                "law",
            ),
            (
                "https://supreme.justia.com/cases/federal/us/526/172/",
                "Minnesota v. Mille Lacs Band of Chippewa Indians, 526 U.S. 172 (1999)",
                "Landmark decision affirming 1837 Treaty usufructuary rights to hunt, fish, and gather across ceded territories.",
                "The Supreme Court ruled that the Mille Lacs Band retained its usufructuary rights under the "
                "1837 Treaty. Neither the 1850 Executive Order, the 1855 Treaty, nor Minnesota's admission "
                "into the Union on an equal footing abrogated those reserved treaty hunting, fishing, and gathering rights.",
                "law",
            ),
            (
                "https://supreme.justia.com/cases/federal/us/587/17-532/",
                "Herrera v. Wyoming, 587 U.S. ___ (2019) — Equal Footing & Treaty Rights",
                "Off-reservation treaty hunting rights survive statehood and are not extinguished by the equal footing doctrine.",
                "Herrera v. Wyoming overruled Ward v. Race Horse and confirmed that off-reservation treaty "
                "usufructuary rights survive a state's admission to the Union under the equal footing doctrine "
                "unless Congress expresses clear intent to abrogate the treaty.",
                "law",
            ),
            (
                "https://ojibwe.lib.umn.edu/",
                "The Ojibwe People's Dictionary — Anishinaabemowin Double-Vowel Reference",
                "Searchable Anishinaabemowin-English dictionary using the Fiero Double-Vowel orthography.",
                "Boozhoo! Aaniin ezhi-ayaayan? The Ojibwe People's Dictionary preserves Anishinaabemowin "
                "vocabulary, audio recordings from elders, and grammatical forms using the Double-Vowel system.",
                "culture",
            ),
        ]
        for doc in starter_docs:
            self.upsert_document(*doc)

    @staticmethod
    def _build_fts_query(raw_query: str) -> str:
        """Converts user search text into a safe FTS5 prefix/phrase query."""
        tokens = re.findall(r"[\w'-]+", raw_query.strip(), flags=re.UNICODE)
        if not tokens:
            return ""
        # Use prefix matching on the last token for responsive search-as-you-type feel
        parts = []
        for idx, tok in enumerate(tokens):
            escaped = tok.replace('"', '""')
            if idx == len(tokens) - 1 and len(escaped) >= 2:
                parts.append(f'"{escaped}"*')
            else:
                parts.append(f'"{escaped}"')
        return " AND ".join(parts)

    def search(
        self, query: str, category: Optional[str] = None, limit: int = 25
    ) -> Tuple[List[Dict[str, object]], float]:
        """Executes a BM25-ranked FTS5 query and returns (results, elapsed_ms)."""
        t0 = time.perf_counter()
        fts_q = self._build_fts_query(query)
        if not fts_q:
            return [], 0.0

        sql = """
            SELECT
                d.id,
                d.url,
                d.title,
                d.summary,
                d.category,
                d.indexed_at,
                bm25(documents_fts, 5.0, 2.5, 1.0, 2.0) AS score,
                snippet(documents_fts, 2, '<mark>', '</mark>', '...', 28) AS snippet
            FROM documents_fts
            JOIN documents d ON documents_fts.rowid = d.id
            WHERE documents_fts MATCH ?
        """
        params: List[object] = [fts_q]

        if category and category != "all":
            sql += " AND d.category = ?"
            params.append(category)

        sql += " ORDER BY score ASC LIMIT ?"
        params.append(limit)

        with self._lock, self._connect() as conn:
            try:
                rows = conn.execute(sql, params).fetchall()
            except sqlite3.OperationalError:
                rows = []
            if not rows and " AND " in fts_q:
                # Partial-match fallback: one wrong or extra word should not
                # zero out a search. Common glue words are dropped so a name
                # search does not match every document containing "the";
                # BM25 still ranks the closest real matches first.
                stopwords = {
                    "the", "a", "an", "of", "and", "or",
                    "to", "in", "on", "for", "v", "vs", "is",
                }
                toks = [
                    t
                    for t in re.findall(r"[\w'-]+", query.strip(), flags=re.UNICODE)
                    if t.lower() not in stopwords
                ]
                if toks:
                    parts = []
                    for idx, tok in enumerate(toks):
                        esc = tok.replace('"', '""')
                        if idx == len(toks) - 1 and len(esc) >= 2:
                            parts.append(f'"{esc}"*')
                        else:
                            parts.append(f'"{esc}"')
                    params[0] = " OR ".join(parts)
                    try:
                        rows = conn.execute(sql, params).fetchall()
                    except sqlite3.OperationalError:
                        rows = []

        results = []
        for row in rows:
            results.append(
                {
                    "id": row["id"],
                    "url": row["url"],
                    "title": row["title"],
                    "summary": row["summary"],
                    "snippet": row["snippet"] or html.escape(row["summary"]),
                    "category": row["category"],
                    "indexed_at": row["indexed_at"],
                    "score": round(abs(float(row["score"])), 3),
                }
            )

        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        return results, elapsed_ms

    def export_documents(self) -> List[Dict[str, object]]:
        """All indexed documents as plain dicts (for /api/export backups)."""
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT url, title, summary, body, category FROM documents ORDER BY id"
            ).fetchall()
        return [dict(r) for r in rows]

    def stats(self) -> Dict[str, object]:
        with self._lock, self._connect() as conn:
            total = conn.execute("SELECT COUNT(*) FROM documents").fetchone()[0]
            cats = conn.execute(
                "SELECT category, COUNT(*) as cnt FROM documents GROUP BY category ORDER BY cnt DESC"
            ).fetchall()
        return {
            "total_documents": total,
            "categories": {r["category"]: r["cnt"] for r in cats},
        }


# ==============================================================================
# 3B. LIVE WEB SEARCH — fetched by this node on request, never stored/logged
# ==============================================================================

_BROWSER_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/120.0 Safari/537.36"
)
_web_cache: Dict[Tuple[str, int], Tuple[float, List[Dict[str, object]], str]] = {}
_web_cache_lock = threading.Lock()
_WEB_CACHE_TTL = 300.0


def _collapse(text: str) -> str:
    return re.sub(r"\s+", " ", text).strip()


def _fetch_page_text(url: str, timeout: int = 12) -> Optional[str]:
    req = urllib.request.Request(url, headers={"User-Agent": _BROWSER_UA})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read(3_000_000)
        return raw.decode("utf-8", errors="replace")
    except Exception:
        return None


class _DDGParser(HTMLParser):
    """Extracts results from DuckDuckGo's HTML endpoint (result__a / result__snippet)."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.results: List[Dict[str, str]] = []
        self._cur: Optional[Dict[str, str]] = None
        self._capture: Optional[str] = None
        self._buf: List[str] = []

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        attr = dict(attrs)
        cls = attr.get("class", "") or ""
        if tag == "a" and "result__a" in cls:
            self._cur = {"url": attr.get("href", "") or "", "title": "", "summary": ""}
            self._capture = "title"
            self._buf = []
        elif "result__snippet" in cls and self._cur is not None:
            self._capture = "summary"
            self._buf = []

    def handle_data(self, data: str) -> None:
        if self._capture:
            self._buf.append(data)

    def handle_endtag(self, tag: str) -> None:
        if self._capture == "title" and tag == "a" and self._cur is not None:
            self._cur["title"] = _collapse("".join(self._buf))
            self._capture = None
        elif (
            self._capture == "summary"
            and tag in ("a", "td", "div")
            and self._cur is not None
        ):
            self._cur["summary"] = _collapse("".join(self._buf))
            self._capture = None
            url = self._cur["url"]
            if "uddg=" in url:
                qs = urllib.parse.parse_qs(urllib.parse.urlparse(url).query)
                if qs.get("uddg"):
                    url = qs["uddg"][0]
            if url.startswith("//"):
                url = "https:" + url
            self._cur["url"] = url
            if self._cur["title"] and url.startswith(("http://", "https://")):
                self.results.append(self._cur)
            self._cur = None


class _BingParser(HTMLParser):
    """Extracts results from Bing result pages (li.b_algo blocks)."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.results: List[Dict[str, str]] = []
        self._in_algo = False
        self._in_h2 = False
        self._cur: Optional[Dict[str, str]] = None
        self._capture: Optional[str] = None
        self._buf: List[str] = []

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        attr = dict(attrs)
        cls = attr.get("class", "") or ""
        if tag == "li" and "b_algo" in cls:
            self._in_algo = True
            self._cur = {"url": "", "title": "", "summary": ""}
        elif self._in_algo and tag == "h2":
            self._in_h2 = True
        elif (
            self._in_algo
            and self._in_h2
            and tag == "a"
            and self._cur is not None
            and not self._cur["url"]
        ):
            self._cur["url"] = attr.get("href", "") or ""
            self._capture = "title"
            self._buf = []
        elif (
            self._in_algo
            and tag == "p"
            and self._cur is not None
            and not self._cur["summary"]
        ):
            self._capture = "summary"
            self._buf = []

    def handle_data(self, data: str) -> None:
        if self._capture:
            self._buf.append(data)

    def handle_endtag(self, tag: str) -> None:
        if tag == "h2":
            self._in_h2 = False
            if self._capture == "title" and self._cur is not None:
                self._cur["title"] = _collapse("".join(self._buf))
                self._capture = None
        elif tag == "p" and self._capture == "summary" and self._cur is not None:
            self._cur["summary"] = _collapse("".join(self._buf))
            self._capture = None
        elif tag == "li" and self._in_algo:
            if (
                self._cur
                and self._cur["title"]
                and self._cur["url"].startswith(("http://", "https://"))
            ):
                self.results.append(self._cur)
            self._in_algo = False
            self._cur = None


def _decode_bing_redirect(url: str) -> str:
    """Bing result links are usually bing.com/ck/a redirects whose 'u'
    parameter carries the real destination (base64, prefixed 'a1'). Decode
    it so results show — and open — the actual page, not Bing's tracker."""
    if "bing.com/ck/a" not in url:
        return url
    try:
        qs = urllib.parse.parse_qs(urllib.parse.urlparse(url).query)
        token = (qs.get("u") or [""])[0]
        if token.startswith("a1"):
            token = token[2:]
            token += "=" * (-len(token) % 4)
            decoded = base64.urlsafe_b64decode(token).decode("utf-8")
            if decoded.startswith(("http://", "https://")):
                return decoded
    except Exception:
        pass
    return url


def _web_result(raw: Dict[str, str], source: str) -> Dict[str, object]:
    summary = raw.get("summary", "")
    return {
        "id": 0,
        "url": _decode_bing_redirect(raw["url"]),
        "title": raw["title"],
        "summary": summary,
        "snippet": html.escape(summary),
        "category": "web",
        "source": source,
        "indexed_at": "",
        "score": 0.0,
    }


def _web_search_once(
    query: str, limit: int = 10
) -> Tuple[List[Dict[str, object]], Optional[str], Optional[str]]:
    """One pass at the live web for one exact query string: DuckDuckGo
    first, Bing as fallback. Returns (results, source_name, error).
    A short in-memory cache keeps repeat searches fast and polite.
    """
    key = (query.strip().lower(), limit)
    now = time.time()
    with _web_cache_lock:
        hit = _web_cache.get(key)
        if hit and now - hit[0] < _WEB_CACHE_TTL:
            return list(hit[1]), hit[2], None

    errors: List[str] = []

    ddg_html = _fetch_page_text(
        "https://html.duckduckgo.com/html/?q=" + urllib.parse.quote_plus(query)
    )
    if ddg_html:
        parser = _DDGParser()
        try:
            parser.feed(ddg_html)
        except Exception:
            pass
        results = [_web_result(r, "DuckDuckGo") for r in parser.results[:limit]]
        if results:
            with _web_cache_lock:
                _web_cache[key] = (now, results, "DuckDuckGo")
            return results, "DuckDuckGo", None
        errors.append("DuckDuckGo returned no results")
    else:
        errors.append("DuckDuckGo unreachable")

    bing_html = _fetch_page_text(
        "https://www.bing.com/search?q=" + urllib.parse.quote_plus(query)
    )
    if bing_html:
        bing_parser = _BingParser()
        try:
            bing_parser.feed(bing_html)
        except Exception:
            pass
        results = [_web_result(r, "Bing") for r in bing_parser.results[:limit]]
        if results:
            with _web_cache_lock:
                _web_cache[key] = (now, results, "Bing")
            return results, "Bing", None
        errors.append("Bing returned no results")
    else:
        errors.append("Bing unreachable")

    return [], None, "; ".join(errors)


def _keep_relevant(
    results: List[Dict[str, object]], query: str
) -> List[Dict[str, object]]:
    """Drops obvious off-topic results from a merged/plain web run: a result
    whose title and snippet together mention fewer than two of the query's
    real words is almost never what a multi-word search meant (a search for
    a name should not surface a movie that shares one word with it). If the
    filter would empty the list, the original list is kept — never worse.
    """
    stop = {
        "the", "and", "for", "with", "from", "that", "this",
        "com", "net", "org", "www", "http", "https", "html",
    }
    toks = {
        t.lower()
        for t in re.findall(r"[A-Za-z0-9']+", query)
        if len(t) >= 3 and t.lower() not in stop
    }
    if len(toks) < 3:
        return results

    def hits(r: Dict[str, object]) -> int:
        hay = (str(r.get("title", "")) + " " + str(r.get("summary", ""))).lower()
        return sum(1 for t in toks if t in hay)

    kept = [r for r in results if hits(r) >= 2]
    return kept or results


_CALC_OPS = {
    ast.Add: operator.add,
    ast.Sub: operator.sub,
    ast.Mult: operator.mul,
    ast.Div: operator.truediv,
    ast.FloorDiv: operator.floordiv,
    ast.Mod: operator.mod,
    ast.Pow: operator.pow,
    ast.USub: operator.neg,
    ast.UAdd: operator.pos,
}


def _eval_calc(node: ast.AST) -> float:
    if isinstance(node, ast.Expression):
        return _eval_calc(node.body)
    if isinstance(node, ast.Constant) and isinstance(node.value, (int, float)):
        return float(node.value)
    if isinstance(node, ast.BinOp) and type(node.op) in _CALC_OPS:
        left, right = _eval_calc(node.left), _eval_calc(node.right)
        if isinstance(node.op, ast.Pow) and abs(right) > 1000:
            raise ValueError("exponent too large")
        return float(_CALC_OPS[type(node.op)](left, right))
    if isinstance(node, ast.UnaryOp) and type(node.op) in _CALC_OPS:
        return float(_CALC_OPS[type(node.op)](_eval_calc(node.operand)))
    raise ValueError("not arithmetic")


def instant_answer(query: str) -> Optional[str]:
    """A calculator that never touches the network: if the whole query is
    arithmetic, answer it locally (grant math: 250*12 = 3,000). Anything
    that is not pure numbers-and-operators returns None."""
    q = query.strip().replace(",", "")
    if (
        not re.fullmatch(r"[\d\s\.\+\-\*/%\(\)]+", q)
        or not any(c.isdigit() for c in q)
        or not any(c in "+-*/%" for c in q)
    ):
        return None
    try:
        value = _eval_calc(ast.parse(q, mode="eval"))
    except Exception:
        return None
    if value == int(value) and abs(value) < 1e15:
        return f"{q} = {int(value):,}"
    return f"{q} = {value:,.4f}".rstrip("0").rstrip(".")


def web_search(
    query: str, limit: int = 10
) -> Tuple[List[Dict[str, object]], Optional[str], Optional[str]]:
    """Live web search fetched by THIS node, on request only.

    Results go only to the caller — never written to the private index and
    never logged. For queries of three or more words the exact phrase is
    tried first ("leech lake band of ojibwe" should find the Band, not the
    animal); if the phrase run comes back thin, plain results merge in
    behind it, de-duplicated by URL.
    """
    q = query.strip()
    if re.fullmatch(r"[\w-]+(\.[\w-]+)+", q):
        # A bare domain ("bigdadthechairman.com") is an address, not a
        # question — engines that treat it as words return junk. Answer with
        # the site itself first (fetched live), then exact-phrase matches.
        domain = q.lower()
        results: List[Dict[str, object]] = []
        info = fetch_and_parse_url("https://" + domain)
        if info and info.get("title"):
            results.append(
                _web_result(
                    {
                        "url": "https://" + domain,
                        "title": str(info["title"]),
                        "summary": str(info.get("summary", ""))[:300],
                    },
                    "Direct",
                )
            )
        quoted, quoted_source, _ = _web_search_once(f'"{domain}"', limit)
        sld = domain.split(".")[0]
        for r in quoted:
            hay = (
                str(r["url"]) + " " + str(r["title"]) + " " + str(r.get("summary", ""))
            ).lower()
            if str(r["url"]).rstrip("/") != "https://" + domain and sld in hay:
                results.append(r)
        if results:
            return results[:limit], quoted_source or "Direct", None
        return _web_search_once(q, limit)
    if len(q.split()) >= 3 and '"' not in q:
        phrase_results, phrase_source, _ = _web_search_once(f'"{q}"', limit)
        phrase_results = _keep_relevant(phrase_results, q)
        if len(phrase_results) >= 3:
            return phrase_results, phrase_source, None
        plain_results, plain_source, plain_error = _web_search_once(q, limit)
        merged: List[Dict[str, object]] = []
        seen = set()
        for r in phrase_results + plain_results:
            if r["url"] not in seen:
                seen.add(r["url"])
                merged.append(r)
        if merged:
            return _keep_relevant(merged, q)[:limit], phrase_source or plain_source, None
        return [], None, plain_error
    return _web_search_once(q, limit)


# ==============================================================================
# 4. BACKGROUND CRAWLER & LOCAL DIRECTORY INDEXER
# ==============================================================================

class CrawlManager:
    """Manages asynchronous background web crawls and local Markdown/Text indexing."""

    def __init__(self, db: SearchDatabase):
        self.db = db
        self.status = {
            "running": False,
            "pages_indexed": 0,
            "current_url": "",
            "last_message": "Idle — ready to crawl URLs or index local notes.",
        }
        self._lock = threading.Lock()

    def start_web_crawl(
        self, seed_url: str, max_pages: int = 15, category: str = "web"
    ) -> bool:
        with self._lock:
            if self.status["running"]:
                return False
            self.status["running"] = True
            self.status["pages_indexed"] = 0
            self.status["current_url"] = seed_url
            self.status["last_message"] = f"Starting crawl at {seed_url}..."

        thread = threading.Thread(
            target=self._crawl_worker,
            args=(seed_url, max_pages, category),
            daemon=True,
        )
        thread.start()
        return True

    def _crawl_worker(self, seed_url: str, max_pages: int, category: str) -> None:
        visited = set()
        queue = [seed_url]
        seed_netloc = urllib.parse.urlparse(seed_url).netloc
        indexed = 0

        try:
            while queue and indexed < max_pages:
                url = queue.pop(0)
                if url in visited:
                    continue
                visited.add(url)

                with self._lock:
                    self.status["current_url"] = url

                parsed = fetch_and_parse_url(url)
                if parsed and parsed["body"]:
                    self.db.upsert_document(
                        url=url,
                        title=str(parsed["title"]),
                        summary=str(parsed["summary"]),
                        body=str(parsed["body"]),
                        category=category,
                    )
                    indexed += 1
                    with self._lock:
                        self.status["pages_indexed"] = indexed

                    # Queue internal links from the same domain
                    for link in parsed["links"]:
                        if (
                            link not in visited
                            and urllib.parse.urlparse(link).netloc == seed_netloc
                        ):
                            queue.append(link)

                time.sleep(0.35)  # Polite crawl delay
        finally:
            with self._lock:
                self.status["running"] = False
                self.status["current_url"] = ""
                self.status["last_message"] = (
                    f"Completed crawl: {indexed} page(s) indexed from {seed_netloc}."
                )

    def index_local_folder(self, folder_path: str, category: str = "docs") -> int:
        """Indexes local .md, .txt, and .html files into the private search engine."""
        if not os.path.isdir(folder_path):
            return 0
        count = 0
        for root, _, files in os.walk(folder_path):
            for fname in files:
                if fname.lower().endswith((".md", ".txt", ".html", ".htm")):
                    full_path = os.path.join(root, fname)
                    try:
                        with open(full_path, "r", encoding="utf-8", errors="replace") as f:
                            raw = f.read(500_000)
                        clean_text = re.sub(r"<[^>]+>", " ", raw)
                        clean_text = re.sub(r"\s+", " ", clean_text).strip()
                        if not clean_text:
                            continue
                        file_url = f"file://{os.path.abspath(full_path)}"
                        self.db.upsert_document(
                            url=file_url,
                            title=fname,
                            summary=clean_text[:240],
                            body=clean_text,
                            category=category,
                        )
                        count += 1
                    except Exception:
                        continue
        with self._lock:
            self.status["last_message"] = f"Indexed {count} local file(s) from {folder_path}."
        return count


# ==============================================================================
# 5. MODERN WEB UI (SINGLE-PAGE APP SERVED OVER TAILSCALE)
# ==============================================================================

HTML_TEMPLATE = r"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>SonicTailSearch • Private Tailnet Search</title>
  <link rel="search" type="application/opensearchdescription+xml" title="SonicTailSearch" href="/opensearch.xml" />
  <link rel="icon" type="image/png" sizes="192x192" href="/icon-192.png" />
  <link rel="apple-touch-icon" href="/icon-512.png" />
  <link rel="manifest" href="/manifest.json" />
  <meta name="theme-color" content="#1d0b38" />
  <style>
    :root {
      --bg: #0b0f17;
      --surface: #121826;
      --surface-hover: #182032;
      --border: #232d42;
      --text: #f1f5f9;
      --muted: #94a3b8;
      --accent: #38bdf8;
      --accent-glow: rgba(56, 189, 248, 0.18);
      --green: #10b981;
      --badge-bg: #1e293b;
      --mark-bg: rgba(56, 189, 248, 0.25);
      --mark-text: #bae6fd;
    }
    @media (prefers-color-scheme: light) {
      :root {
        --bg: #f8fafc;
        --surface: #ffffff;
        --surface-hover: #f1f5f9;
        --border: #e2e8f0;
        --text: #0f172a;
        --muted: #64748b;
        --accent: #0284c7;
        --accent-glow: rgba(2, 132, 199, 0.14);
        --green: #059669;
        --badge-bg: #f1f5f9;
        --mark-bg: rgba(2, 132, 199, 0.18);
        --mark-text: #0369a1;
      }
    }
    * { box-sizing: border-box; margin: 0; padding: 0; }
    body {
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Inter, sans-serif;
      background: var(--bg);
      color: var(--text);
      line-height: 1.6;
      min-height: 100vh;
      display: flex;
      flex-direction: column;
    }
    header {
      border-bottom: 1px solid var(--border);
      background: var(--surface);
      padding: 0.9rem 1.5rem;
      display: flex;
      align-items: center;
      justify-content: space-between;
      flex-wrap: wrap;
      gap: 0.75rem;
    }
    .brand {
      display: flex;
      align-items: center;
      gap: 0.65rem;
      font-weight: 700;
      font-size: 1.15rem;
      letter-spacing: -0.02em;
    }
    .shield-dot {
      width: 10px;
      height: 10px;
      border-radius: 50%;
      background: var(--green);
      box-shadow: 0 0 10px var(--green);
    }
    .status-pill {
      display: inline-flex;
      align-items: center;
      gap: 0.5rem;
      font-size: 0.8rem;
      padding: 0.35rem 0.75rem;
      border-radius: 999px;
      background: var(--badge-bg);
      border: 1px solid var(--border);
      color: var(--muted);
    }
    .status-pill code {
      color: var(--accent);
      font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
    }
    main {
      width: 100%;
      max-width: 860px;
      margin: 0 auto;
      padding: 2.25rem 1.25rem 4rem;
      flex: 1;
    }
    .hero {
      text-align: center;
      margin-bottom: 1.75rem;
    }
    .hero h1 {
      font-size: 2rem;
      font-weight: 800;
      letter-spacing: -0.03em;
      margin-bottom: 0.35rem;
    }
    .hero p {
      color: var(--muted);
      font-size: 0.95rem;
    }
    .search-box-wrap {
      position: relative;
      display: flex;
      gap: 0.5rem;
      margin-bottom: 1rem;
    }
    input[type="text"], input[type="url"], input[type="number"], select {
      background: var(--surface);
      border: 1px solid var(--border);
      color: var(--text);
      border-radius: 12px;
      padding: 0.85rem 1.1rem;
      font-size: 1rem;
      outline: none;
      transition: border-color 0.15s, box-shadow 0.15s;
    }
    input[type="text"]:focus, input[type="url"]:focus, select:focus {
      border-color: var(--accent);
      box-shadow: 0 0 0 4px var(--accent-glow);
    }
    #searchInput {
      flex: 1;
      font-size: 1.05rem;
    }
    button {
      background: var(--accent);
      color: #06101d;
      font-weight: 600;
      border: none;
      border-radius: 12px;
      padding: 0.85rem 1.35rem;
      cursor: pointer;
      font-size: 0.95rem;
      transition: opacity 0.15s, transform 0.08s;
    }
    button:hover { opacity: 0.92; }
    button:active { transform: scale(0.98); }
    button.secondary {
      background: var(--surface);
      color: var(--text);
      border: 1px solid var(--border);
    }
    .tabs {
      display: flex;
      align-items: center;
      justify-content: space-between;
      flex-wrap: wrap;
      gap: 0.75rem;
      margin-bottom: 1.5rem;
      border-bottom: 1px solid var(--border);
      padding-bottom: 0.75rem;
    }
    .tab-group {
      display: flex;
      gap: 0.4rem;
      flex-wrap: wrap;
    }
    .tab {
      background: transparent;
      color: var(--muted);
      padding: 0.4rem 0.85rem;
      border-radius: 8px;
      font-size: 0.88rem;
      font-weight: 600;
    }
    .tab.active {
      background: var(--accent-glow);
      color: var(--accent);
    }
    .meta-bar {
      font-size: 0.82rem;
      color: var(--muted);
    }
    .results-list {
      display: flex;
      flex-direction: column;
      gap: 1rem;
    }
    .result-card {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 14px;
      padding: 1.15rem 1.3rem;
      transition: border-color 0.15s, transform 0.12s;
    }
    .result-card:hover {
      border-color: var(--accent);
      transform: translateY(-1px);
    }
    .result-url {
      display: flex;
      align-items: center;
      gap: 0.5rem;
      font-size: 0.8rem;
      color: var(--muted);
      margin-bottom: 0.25rem;
      word-break: break-all;
    }
    .cat-tag {
      text-transform: uppercase;
      font-size: 0.68rem;
      font-weight: 700;
      padding: 0.15rem 0.45rem;
      border-radius: 6px;
      background: var(--badge-bg);
      color: var(--accent);
      border: 1px solid var(--border);
    }
    .result-title {
      display: inline-block;
      font-size: 1.12rem;
      font-weight: 700;
      color: var(--accent);
      text-decoration: none;
      margin-bottom: 0.35rem;
    }
    .result-title:hover { text-decoration: underline; }
    .result-snippet {
      font-size: 0.92rem;
      color: var(--text);
      opacity: 0.9;
    }
    mark {
      background: var(--mark-bg);
      color: var(--mark-text);
      padding: 0.05rem 0.25rem;
      border-radius: 4px;
      font-weight: 600;
    }
    .drawer {
      margin-top: 2.25rem;
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 14px;
      padding: 1.25rem;
    }
    .drawer h2 {
      font-size: 1rem;
      margin-bottom: 0.35rem;
    }
    .drawer p {
      font-size: 0.85rem;
      color: var(--muted);
      margin-bottom: 1rem;
    }
    .grid-form {
      display: grid;
      grid-template-columns: 1fr auto auto auto;
      gap: 0.5rem;
    }
    @media (max-width: 680px) {
      .grid-form { grid-template-columns: 1fr; }
    }
    .crawl-status {
      margin-top: 0.85rem;
      font-size: 0.82rem;
      color: var(--accent);
      font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
    }
    .bang-hints {
      display: flex;
      gap: 0.5rem;
      flex-wrap: wrap;
      margin-bottom: 1.1rem;
      font-size: 0.8rem;
      color: var(--muted);
    }
    .bang-chip {
      background: var(--surface);
      border: 1px solid var(--border);
      padding: 0.2rem 0.55rem;
      border-radius: 6px;
      cursor: pointer;
    }
    .bang-chip:hover { border-color: var(--accent); color: var(--accent); }
  </style>
</head>
<body>
  <header>
    <div class="brand">
      <span class="shield-dot"></span>
      <span>SonicTailSearch</span>
    </div>
    <div class="status-pill">
      <span>Tailscale Node:</span>
      <code>__BIND_HOST__:__BIND_PORT__</code>
      <span>•</span>
      <span id="docCount">0 docs</span>
    </div>
  </header>

  <main>
    <section class="hero">
      <h1>SonicTailSearch</h1>
      <p>Fast private search inside your WireGuard mesh — your files first, the live web only when you ask.</p>
    </section>

    <div class="search-box-wrap">
      <input
        type="text"
        id="searchInput"
        placeholder="Search treaties, cases, notes — or try !bryan, !millelacs, !leechlake..."
        autocomplete="off"
        autofocus
      />
      <button onclick="runSearch()">Search</button>
    </div>

    <div class="bang-hints">
      <label>
        <input type="checkbox" id="webToggle" />
        Also search the live web — fetched by this node via DuckDuckGo (for web searches, your query goes to the search provider; private searches never leave the mesh)
      </label>
    </div>

    <div class="tabs">
      <div class="tab-group" id="categoryTabs">
        <button class="tab active" data-cat="all" onclick="setCategory('all', this)">All</button>
        <button class="tab" data-cat="law" onclick="setCategory('law', this)">Law &amp; Treaties</button>
        <button class="tab" data-cat="docs" onclick="setCategory('docs', this)">Docs &amp; Notes</button>
        <button class="tab" data-cat="culture" onclick="setCategory('culture', this)">Language &amp; Culture</button>
        <button class="tab" data-cat="web" onclick="setCategory('web', this)">Crawled Web</button>
      </div>
      <div class="meta-bar" id="metaBar">Ready</div>
    </div>

    <div class="results-list" id="resultsList"></div>

    <section class="drawer">
      <h2>Add Sources to Your Tailnet Index</h2>
      <p>Crawl any website from your server's IP or index a local directory of Markdown/Text notes.</p>
      <div class="grid-form">
        <input type="url" id="crawlUrl" placeholder="https://example.org/articles" />
        <select id="crawlCategory">
          <option value="web">Category: Web</option>
          <option value="law">Category: Law</option>
          <option value="docs">Category: Docs</option>
          <option value="culture">Category: Culture</option>
        </select>
        <input type="number" id="crawlPages" value="10" min="1" max="50" style="width: 85px;" title="Max pages" />
        <button class="secondary" onclick="triggerCrawl()">Crawl URL</button>
      </div>

      <div class="grid-form" style="margin-top: 0.75rem; grid-template-columns: 1fr auto auto;">
        <input type="text" id="localFolder" placeholder="/home/user/notes (local Markdown/TXT folder)" />
        <select id="localCategory">
          <option value="docs">Category: Docs</option>
          <option value="law">Category: Law</option>
        </select>
        <button class="secondary" onclick="indexFolder()">Index Folder</button>
      </div>

      <div class="grid-form" style="margin-top: 0.75rem; grid-template-columns: auto auto 1fr;">
        <button class="secondary" type="button" onclick="downloadExport()">Export index (JSON)</button>
        <button class="secondary" onclick="document.getElementById('importFile').click()">Import index (JSON)</button>
        <input type="file" id="importFile" accept=".json,application/json" style="display: none;" onchange="importIndex(this)" />
        <span>Back up your whole index, or move it to another machine.</span>
      </div>

      <div class="crawl-status" id="crawlStatus">Status: Idle</div>
    </section>
  </main>

  <script>
    let currentCategory = "all";
    let debounceTimer = null;

    const searchInput = document.getElementById("searchInput");
    const resultsList = document.getElementById("resultsList");
    const metaBar = document.getElementById("metaBar");

    async function apiFetch(url, opts = {}) {
      const headers = Object.assign({}, opts.headers || {}, {
        "X-Access-Token": sessionStorage.getItem("stsToken") || ""
      });
      let res = await fetch(url, Object.assign({}, opts, { headers }));
      if (res.status === 401) {
        const t = prompt("This SonicTailSearch asks for its access token:");
        if (t) {
          sessionStorage.setItem("stsToken", t);
          headers["X-Access-Token"] = t;
          res = await fetch(url, Object.assign({}, opts, { headers }));
        }
      }
      return res;
    }

    searchInput.addEventListener("input", () => {
      clearTimeout(debounceTimer);
      debounceTimer = setTimeout(runSearch, 140);
    });

    searchInput.addEventListener("keydown", (e) => {
      if (e.key === "Enter") runSearch();
    });

    function applySample(text) {
      searchInput.value = text;
      runSearch();
    }

    function setCategory(cat, btn) {
      currentCategory = cat;
      document.querySelectorAll(".tab").forEach(t => t.classList.remove("active"));
      btn.classList.add("active");
      runSearch();
    }

    const BANG_ALIASES = {
      bryan: "Bryan v. Itasca County Public Law 280 taxation trust land",
      millelacs: "Minnesota v. Mille Lacs Band treaty rights",
      leechlake: "Leech Lake Band of Ojibwe",
      herrera: "Herrera v. Wyoming treaty hunting rights"
    };

    function parseBang(raw) {
      const cat = raw.match(/^!(law|docs|culture|web|all)\s+(.*)$/i);
      if (cat) {
        return { category: cat[1].toLowerCase(), query: cat[2].trim() };
      }
      const alias = raw.match(/^!(\w+)\s*(.*)$/i);
      if (alias && BANG_ALIASES[alias[1].toLowerCase()]) {
        const extra = alias[2].trim();
        return {
          category: "all",
          query: BANG_ALIASES[alias[1].toLowerCase()] + (extra ? " " + extra : "")
        };
      }
      return { category: currentCategory, query: raw.trim() };
    }

    async function runSearch() {
      const raw = searchInput.value;
      const { category, query } = parseBang(raw);

      if (!query) {
        resultsList.innerHTML = "";
        metaBar.textContent = "Type a query above to search your private index.";
        return;
      }

      const webOn = category === "web" || document.getElementById("webToggle").checked;
      const url = `/api/search?q=${encodeURIComponent(query)}&category=${encodeURIComponent(category)}&web=${webOn ? "1" : "0"}`;
      const res = await apiFetch(url);
      const data = await res.json();
      const webResults = data.web_results || [];

      metaBar.textContent = `${data.results.length} private result(s) in ${data.elapsed_ms} ms` +
        (webOn ? ` • ${webResults.length} web result(s)${data.web_source ? " via " + data.web_source : ""}` : "");

      const cardFor = (item) => `
        <article class="result-card">
          <div class="result-url">
            <span class="cat-tag">${escapeHtml(item.category)}</span>
            <span>${escapeHtml(item.url)}</span>
          </div>
          <a class="result-title" href="${escapeHtml(item.url)}" target="_blank" rel="noopener noreferrer">
            ${escapeHtml(item.title)}
          </a>
          <div class="result-snippet">${item.snippet}</div>
        </article>`;

      const webCardFor = (item, i) => `
        <article class="result-card">
          <div class="result-url">
            <span class="cat-tag">${escapeHtml(item.category)}</span>
            <span>${escapeHtml(item.url)}</span>
          </div>
          <a class="result-title" href="${escapeHtml(item.url)}" target="_blank" rel="noopener noreferrer">
            ${escapeHtml(item.title)}
          </a>
          <div class="result-snippet">${item.snippet}</div>
          <div style="margin-top: 0.45rem;">
            <button class="secondary" onclick="saveToIndex(this, ${i})">+ Save to my index</button>
          </div>
        </article>`;

      if (data.results.length === 0 && webResults.length === 0 && !data.answer) {
        resultsList.innerHTML = `
          <div class="result-card">
            <div class="result-snippet">No matching documents found for <strong>${escapeHtml(query)}</strong>. Try crawling a URL or indexing local notes below.${data.web_error ? " Live web search also came back empty (" + escapeHtml(data.web_error) + ")." : ""}</div>
          </div>`;
        return;
      }

      let out = "";
      if (data.answer) {
        out += `
          <div class="result-card">
            <div class="result-snippet" style="font-size: 1.2rem;"><strong>${escapeHtml(data.answer)}</strong></div>
          </div>`;
      }
      out += data.results.map(cardFor).join("");
      if (webResults.length > 0) {
        out += `
          <div class="result-card">
            <div class="result-snippet"><strong>From the live web</strong> — fetched by this node via ${escapeHtml(data.web_source || "a web search provider")}. Public results, not from your private index.</div>
          </div>`;
        window._webResults = webResults;
        out += webResults.map((item, i) => webCardFor(item, i)).join("");
      } else if (webOn && data.web_error) {
        out += `
          <div class="result-card">
            <div class="result-snippet">Live web search didn't answer this time (${escapeHtml(data.web_error)}). Your private results above are unaffected.</div>
          </div>`;
      }
      resultsList.innerHTML = out;
    }

    async function triggerCrawl() {
      const url = document.getElementById("crawlUrl").value.trim();
      const category = document.getElementById("crawlCategory").value;
      const maxPages = parseInt(document.getElementById("crawlPages").value || "10", 10);
      if (!url) return;

      const res = await apiFetch("/api/crawl", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ url, category, max_pages: maxPages })
      });
      const data = await res.json();
      document.getElementById("crawlStatus").textContent = "Status: " + data.message;
      pollStatus();
    }

    async function indexFolder() {
      const folder = document.getElementById("localFolder").value.trim();
      const category = document.getElementById("localCategory").value;
      if (!folder) return;

      const res = await apiFetch("/api/index-folder", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ folder, category })
      });
      const data = await res.json();
      document.getElementById("crawlStatus").textContent = "Status: " + data.message;
      refreshStats();
    }

    async function saveToIndex(btn, i) {
      const item = (window._webResults || [])[i];
      if (!item) return;
      btn.disabled = true;
      btn.textContent = "Saving...";
      try {
        const res = await apiFetch("/api/save", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ url: item.url })
        });
        const data = await res.json();
        btn.textContent = data.saved ? "✓ Saved to index" : "Couldn't save that page";
        if (data.saved) refreshStats();
      } catch (e) {
        btn.textContent = "Couldn't save that page";
      }
    }

    async function downloadExport() {
      const res = await apiFetch("/api/export");
      if (!res.ok) return;
      const blob = await res.blob();
      const a = document.createElement("a");
      a.href = URL.createObjectURL(blob);
      a.download = "sonictailsearch-index.json";
      a.click();
      URL.revokeObjectURL(a.href);
    }

    async function importIndex(input) {
      const file = input.files[0];
      if (!file) return;
      try {
        const text = await file.text();
        const res = await apiFetch("/api/import", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: text
        });
        const data = await res.json();
        document.getElementById("crawlStatus").textContent = "Status: " + (data.message || "Import finished.");
        refreshStats();
      } catch (e) {
        document.getElementById("crawlStatus").textContent = "Status: Import failed — that was not a valid index file.";
      }
      input.value = "";
    }

    async function refreshStats() {
      const res = await apiFetch("/api/stats");
      const data = await res.json();
      document.getElementById("docCount").textContent = `${data.stats.total_documents} docs`;
      const st = data.crawler;
      const msg = st.running
        ? `Crawling (${st.pages_indexed} indexed): ${st.current_url}`
        : st.last_message;
      document.getElementById("crawlStatus").textContent = "Status: " + msg;
    }

    async function pollStatus() {
      await refreshStats();
      setTimeout(refreshStats, 2000);
      setTimeout(refreshStats, 5000);
    }

    function escapeHtml(str) {
      return String(str)
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;");
    }

    document.addEventListener("keydown", (e) => {
      if (e.key === "/" && document.activeElement !== searchInput) {
        e.preventDefault();
        searchInput.focus();
      }
    });

    const startQ = new URLSearchParams(location.search).get("q");
    if (startQ) {
      searchInput.value = startQ;
      runSearch();
    }

    refreshStats();
  </script>
</body>
</html>
"""


# ==============================================================================
# 6. THREADED HTTP SERVER (NO ACCESS LOGGING FOR ZERO-LEAK PRIVACY)
# ==============================================================================

class ThreadedHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


class SearchRequestHandler(http.server.BaseHTTPRequestHandler):
    """Handles UI rendering, search queries, crawler triggers, and stats."""

    db: SearchDatabase
    crawler: CrawlManager
    rendered_html: bytes

    def log_message(self, format: str, *args: object) -> None:
        # Intentionally suppressed so no search queries or client IPs are logged to disk/stdout
        return

    def _send_json(self, payload: Dict[str, object], status: int = 200) -> None:
        encoded = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(encoded)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(encoded)

    def _authorized(self) -> bool:
        """When an access token is configured, API calls must present it."""
        if not ACCESS_TOKEN:
            return True
        given = self.headers.get("X-Access-Token", "")
        return secrets.compare_digest(given, ACCESS_TOKEN)

    def do_GET(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        qs = urllib.parse.parse_qs(parsed.query)

        if path.startswith("/api/") and not self._authorized():
            self._send_json(
                {"error": "Unauthorized — access token required"}, status=401
            )
            return

        if path == "/":
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(self.rendered_html)))
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.end_headers()
            self.wfile.write(self.rendered_html)
            return

        if path in ("/favicon.ico", "/icon-192.png", "/icon-512.png"):
            fname = path.lstrip("/")
            fpath = os.path.join(os.path.dirname(os.path.abspath(__file__)), fname)
            try:
                with open(fpath, "rb") as fh:
                    body = fh.read()
            except Exception:
                self._send_json({"error": "Not found"}, status=404)
                return
            ctype = "image/x-icon" if fname.endswith(".ico") else "image/png"
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "public, max-age=86400")
            self.end_headers()
            self.wfile.write(body)
            return

        if path == "/manifest.json":
            self._send_json(
                {
                    "name": "SonicTailSearch",
                    "short_name": "SonicTail",
                    "start_url": "/",
                    "display": "standalone",
                    "background_color": "#1d0b38",
                    "theme_color": "#1d0b38",
                    "icons": [
                        {"src": "/icon-192.png", "sizes": "192x192", "type": "image/png"},
                        {"src": "/icon-512.png", "sizes": "512x512", "type": "image/png"},
                    ],
                }
            )
            return

        if path == "/opensearch.xml":
            host = (
                self.headers.get("Host", "localhost")
                .replace("&", "&amp;")
                .replace("<", "")
                .replace(">", "")
                .replace('"', "")
            )
            xml = (
                '<?xml version="1.0" encoding="UTF-8"?>\n'
                '<OpenSearchDescription xmlns="http://a9.com/-/spec/opensearch/1.1/">'
                "<ShortName>SonicTailSearch</ShortName>"
                "<Description>Private search across your own devices (SonicTailSearch)</Description>"
                f'<Url type="text/html" template="http://{host}/?q={{searchTerms}}"/>'
                "</OpenSearchDescription>"
            )
            body = xml.encode("utf-8")
            self.send_response(200)
            self.send_header(
                "Content-Type", "application/opensearchdescription+xml; charset=utf-8"
            )
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        if path == "/api/export":
            payload_out = {
                "app": "SonicTailSearch",
                "version": 1,
                "documents": self.db.export_documents(),
            }
            encoded = json.dumps(payload_out).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header(
                "Content-Disposition", 'attachment; filename="sonictailsearch-index.json"'
            )
            self.send_header("Content-Length", str(len(encoded)))
            self.end_headers()
            self.wfile.write(encoded)
            return

        if path == "/api/search":
            query = qs.get("q", [""])[0]
            category = qs.get("category", ["all"])[0]
            results, elapsed_ms = self.db.search(query=query, category=category)
            payload: Dict[str, object] = {
                "query": query,
                "category": category,
                "elapsed_ms": elapsed_ms,
                "answer": instant_answer(query),
                "results": results,
                "web_results": [],
                "web_source": None,
                "web_error": None,
            }
            want_web = qs.get("web", ["0"])[0].lower() in (
                "1",
                "true",
                "yes",
            ) or category == "web"
            if want_web and query.strip():
                web_results, web_source, web_error = web_search(query)
                payload["web_results"] = web_results
                payload["web_source"] = web_source
                payload["web_error"] = web_error
            self._send_json(payload)
            return

        if path == "/api/stats":
            self._send_json(
                {
                    "stats": self.db.stats(),
                    "crawler": self.crawler.status,
                }
            )
            return

        self._send_json({"error": "Not found"}, status=404)

    def do_POST(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        if not self._authorized():
            self._send_json(
                {"error": "Unauthorized — access token required"}, status=401
            )
            return
        content_len = int(self.headers.get("Content-Length", "0"))
        cap = 5_000_000 if parsed.path == "/api/import" else 65536
        raw_body = self.rfile.read(min(content_len, cap))
        try:
            payload = json.loads(raw_body.decode("utf-8")) if raw_body else {}
        except Exception:
            self._send_json({"error": "Invalid JSON"}, status=400)
            return

        if parsed.path == "/api/crawl":
            url = str(payload.get("url", "")).strip()
            category = str(payload.get("category", "web")).strip() or "web"
            max_pages = max(1, min(int(payload.get("max_pages", 10)), 100))

            if not url.startswith(("http://", "https://")):
                self._send_json({"message": "URL must start with http:// or https://"}, status=400)
                return

            started = self.crawler.start_web_crawl(
                seed_url=url, max_pages=max_pages, category=category
            )
            msg = (
                f"Crawling {url} (up to {max_pages} pages)..."
                if started
                else "A crawl is already in progress."
            )
            self._send_json({"started": started, "message": msg})
            return

        if parsed.path == "/api/index-folder":
            folder = str(payload.get("folder", "")).strip()
            category = str(payload.get("category", "docs")).strip() or "docs"
            count = self.crawler.index_local_folder(folder_path=folder, category=category)
            msg = (
                f"Indexed {count} file(s) from {folder}."
                if count > 0
                else f"No readable .md/.txt/.html files found in {folder}."
            )
            self._send_json({"indexed": count, "message": msg})
            return

        if parsed.path == "/api/save":
            url = str(payload.get("url", "")).strip()
            if not url.startswith(("http://", "https://")):
                self._send_json(
                    {"message": "URL must start with http:// or https://"}, status=400
                )
                return
            info = fetch_and_parse_url(url)
            if not info:
                self._send_json({"message": "Could not fetch that page."}, status=400)
                return
            self.db.upsert_document(
                url=url,
                title=str(info.get("title") or url),
                summary=str(info.get("summary", "")),
                body=str(info.get("body", "")),
                category="web",
            )
            self._send_json(
                {"saved": True, "message": f"Saved to your index: {info.get('title') or url}"}
            )
            return

        if parsed.path == "/api/import":
            docs = payload.get("documents", [])
            if not isinstance(docs, list):
                self._send_json(
                    {"message": "Expected an index file with a documents list."},
                    status=400,
                )
                return
            count = 0
            for d in docs:
                if not isinstance(d, dict) or not d.get("url"):
                    continue
                self.db.upsert_document(
                    url=str(d["url"]),
                    title=str(d.get("title") or d["url"]),
                    summary=str(d.get("summary", "")),
                    body=str(d.get("body", "")),
                    category=str(d.get("category", "docs")) or "docs",
                )
                count += 1
            self._send_json(
                {"imported": count, "message": f"Imported {count} document(s) into your index."}
            )
            return

        self._send_json({"error": "Not found"}, status=404)


# ==============================================================================
# 7. MAIN ENTRYPOINT
# ==============================================================================

def main() -> None:
    bind_host, is_tailscale = get_bind_host()
    port = DEFAULT_PORT

    db = SearchDatabase(DB_PATH)
    crawler = CrawlManager(db)

    page_html = (
        HTML_TEMPLATE.replace("__BIND_HOST__", bind_host)
        .replace("__BIND_PORT__", str(port))
        .encode("utf-8")
    )

    SearchRequestHandler.db = db
    SearchRequestHandler.crawler = crawler
    SearchRequestHandler.rendered_html = page_html

    try:
        server = ThreadedHTTPServer((bind_host, port), SearchRequestHandler)
    except OSError as exc:
        print(f"[!] Could not bind to {bind_host}:{port} ({exc}).")
        print("    Tip: Ensure Tailscale is running or set SEARCH_BIND_HOST=127.0.0.1")
        sys.exit(1)

    print("=" * 64)
    print(" SonicTailSearch — Private Tailscale Search Engine")
    print("=" * 64)
    if is_tailscale:
        print(f" [✓] Bound strictly to Tailscale IP : http://{bind_host}:{port}")
        print(" [✓] Reachable from any device on your Tailnet (MagicDNS ready)")
    else:
        print(f" [!] Tailscale CLI IP not detected; bound safely to: http://{bind_host}:{port}")
        print("     Override anytime with: SEARCH_BIND_HOST=100.x.y.z python3 tailscale_search.py")
    print(f" [✓] Database index                 : {os.path.abspath(DB_PATH)}")
    print(" [✓] HTTP query access logging      : DISABLED (Zero-Leak)")
    if ACCESS_TOKEN:
        print(" [✓] Access token                   : ON (API calls require it)")
    else:
        print(" [ ] Access token                   : off (add token.txt to require one)")
    print("=" * 64)

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down SonicTailSearch...")
        server.shutdown()


if __name__ == "__main__":
    main()