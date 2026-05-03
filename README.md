# Custom DNS Resolver using UDP

A DNS resolver written from scratch in Python that speaks the DNS wire protocol directly over UDP. No third-party libraries, no wrappers — just raw sockets and byte manipulation, built purely on the Python standard library.

---

## What it does

Most DNS libraries abstract away what is actually happening under the hood. This project skips all of that and builds every query packet by hand, ships it over UDP, and then manually parses whatever comes back. It was a good way to understand exactly how DNS works at the protocol level.

It supports the most common record types and handles a few edge cases that come up in real-world lookups, like CNAME chains and compressed domain names in responses.

---

## Features

- Builds DNS query packets manually according to RFC 1035
- Sends them over raw UDP sockets to any DNS server you point it at
- Parses raw response bytes without relying on any DNS library
- Supports A, AAAA, MX, CNAME, TXT, and NS record types
- Follows CNAME redirect chains automatically
- Caches resolved records in memory using the TTL from the response
- Falls back to Cloudflare (1.1.1.1) if Google's DNS (8.8.8.8) doesn't respond
- Retries timed-out queries up to a configurable limit
- Can resolve a list of domains from a text file in one go
- Writes a log file alongside the usual console output

---

## Project structure

```
.
├── dns_resolver.py    # CLI entry point
├── resolver.py        # Core resolution logic, retry and fallback handling
├── packet_builder.py  # Constructs the outbound DNS query packet
├── packet_parser.py   # Parses the raw response bytes
├── cache.py           # TTL-based in-memory cache
└── dns_resolver.log   # Created automatically at runtime
```

---

## Usage

**Resolve a domain (A record by default):**
```bash
python dns_resolver.py google.com
```

**Look up a specific record type:**
```bash
python dns_resolver.py gmail.com -t MX
python dns_resolver.py google.com -t AAAA
python dns_resolver.py example.com -t NS
python dns_resolver.py example.com -t TXT
```

**Use a specific DNS server:**
```bash
python dns_resolver.py github.com -s 1.1.1.1
```

**Disable caching:**
```bash
python dns_resolver.py google.com --no-cache
```

**Show the raw query packet in hex:**
```bash
python dns_resolver.py google.com --show-raw
```

**Debug mode (shows every step):**
```bash
python dns_resolver.py google.com -v
```

**Resolve multiple domains from a file:**
```bash
python dns_resolver.py --batch domains.txt -t A
```

The batch file is just one domain per line. Lines starting with `#` are treated as comments and skipped.

---

## Options

| Flag | Default | Description |
|---|---|---|
| `-t`, `--type` | `A` | Record type: A, AAAA, MX, CNAME, TXT, NS |
| `-s`, `--server` | `8.8.8.8` | DNS server to query |
| `--timeout` | `3.0` | Socket timeout in seconds |
| `--retries` | `3` | Number of retry attempts on failure |
| `--no-cache` | off | Disable the local response cache |
| `--show-raw` | off | Print the hex dump of the query packet |
| `-v`, `--verbose` | off | Print debug-level output to the console |
| `--batch FILE` | — | Resolve all domains listed in a file |

---

## Requirements

- Python 3.8 or newer
- Nothing else — no pip installs needed

---

## Example output

```
┌──────────────────────────────────────────────────┐
│ Domain      : google.com                         │
│ Record Type : A                                  │
│ From Cache  : No                                 │
│ Records     : 1                                  │
│ Timestamp   : 2026-05-03T11:19:11.724494         │
├──────────────────────────────────────────────────┤
│  #1  142.251.220.110   TTL: 86s                  │
└──────────────────────────────────────────────────┘
```

---

## Notes

- The cache stores records using the minimum TTL across all returned records, so nothing gets served stale.
- The resolver handles DNS pointer compression (the compression scheme servers use to avoid repeating domain names in packets), including chained pointers and loop detection.
- If the response is truncated (TC flag set), the resolver will warn you and return whatever it managed to receive. TCP fallback is not implemented.
- All domain name comparisons are case-insensitive.
