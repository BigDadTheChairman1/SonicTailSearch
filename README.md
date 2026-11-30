# SonicTailSearch

**Search everything you own, across all your devices, without sending any of it to Google.**

A single-file, standard-library-only Python search engine that runs on your own
machine and serves only your [Tailscale](https://tailscale.com) mesh. Your private
index never leaves your devices. Live web results are fetched only when you ask,
shown separately, and never stored or logged.

## What it does

- **Private full-text search** over your own documents and crawled pages
  (SQLite FTS5 + BM25 ranking, highlighted snippets, search-as-you-type).
- **Folder indexer** — point it at a folder of `.md` / `.txt` / `.html` files and
  they become searchable.
- **Mesh crawler** — indexes pages reachable inside your mesh, starting from a
  URL you give it.
- **Opt-in live web search** — DuckDuckGo first, Bing as fallback. Multi-word
  queries try the exact phrase first, tracker redirect links are decoded to the
  real addresses, and off-topic one-word matches are filtered out.
- **Categories and bang shortcuts** — Law, Docs, Culture, Web tabs, plus
  `!law`, `!docs`, `!culture`, `!web`, `!all` prefixes.
- **Custom case bangs** — `!bryan`, `!millelacs`, `!leechlake`, `!herrera`
  jump straight to the key cases.
- **Calculator answers** — type `250*12` and get an instant, fully local
  answer card. No network involved.
- **Save to index** — one click on any web result files the page into your
  private index.
- **Export / Import** — back up the whole index as JSON, or move it to
  another machine.
- **OpenSearch** — add SonicTailSearch as your browser's built-in search
  engine; `/?q=...` links work, and pressing `/` focuses the search box.
- **App icon & launcher** — a purple-and-gold icon (browser tab, desktop
  shortcut, phone home screen via the web manifest) and a double-click
  Windows launcher. Single-instance guard: extra clicks never spawn
  extra copies.
- **Hybrid blending & semantic rerank** — when your index has fewer than
  3 matches, live web results top it up (labeled, never stored), and a
  TF-IDF reranker surfaces conceptually related documents even without
  exact keyword matches (Unicode tokenizer — Ojibwe syllabics included).
- **Wikipedia knowledge card** on web searches, **Manage Index**
  (list/delete documents), **tailnet device list**, keyboard navigation,
  recent searches (browser-only), copy URL/citation buttons, and a
  one-click index refresh (or scheduled via `SEARCH_AUTOCRAWL_HOURS`).
- **Optional access token + fetch guard** — set a token (`SEARCH_TOKEN`
  or a `token.txt` beside the script) and every API call requires it;
  crawl/save fetches refuse LAN/private addresses.
- **Partial-match fallback** — one misspelled or extra word no longer zeroes out
  a private search.
- Full Unicode support, including Ojibwe syllabics (ᐅᒋᑉᐧᐁᒧᐎᓐ) — syllabic text
  indexes and searches correctly.
- Ships with five starter documents (Federal Indian Law cases, a Tailscale mesh
  guide, and the Ojibwe People's Dictionary) so it works the second it starts.

## Run it

Requires Python 3.10+ and Tailscale running on the machine.

```powershell
cd sonictailsearch
python tailscale_search.py
```

Then open the address it prints, e.g. `http://<your-pc-name>:8088` or
`http://100.x.x.x:8088`, from any device on your tailnet — including your phone.

Stop it with Ctrl+C. Delete the folder and it's gone; there is no installer and
nothing else is touched.

Optional environment knobs: `SEARCH_BIND_HOST`, `SEARCH_PORT` (default 8088),
`SEARCH_DB_PATH` (default `tailscale_search.db` next to the script).

## Security model

There is deliberately **no password**: the tailnet is the lock. The server binds
only to the machine's Tailscale address (never `0.0.0.0`), so only your own
devices can reach it, and traffic between them rides WireGuard encryption.
Anyone you add to your tailnet can search your index and trigger crawls or
folder indexing, so only index folders you are comfortable searching from your
own devices. Live web searches are the one exception to "nothing leaves the
mesh": when you tick the web box, that query goes to the web provider over
HTTPS — the page says so right next to the checkbox.

## Known limits / roadmap

- Search is keyword ranking (BM25), not meaning-based — semantic search using
  local models is planned for V2.
- Phone-side indexing is V2 as well; today the phone is a search client.

## License

MIT
