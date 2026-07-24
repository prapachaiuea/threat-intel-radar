# 📡 Threat Intel Radar

A daily-refreshed dashboard that pulls live indicators of compromise from
three free threat-intel feeds, dedupes them, and answers a specific
question: **does today's active threat landscape match the layer my
detection rules actually watch?**

![Tests](https://github.com/prapachaiuea/threat-intel-radar/actions/workflows/tests.yml/badge.svg)
![Refresh Dashboard](https://github.com/prapachaiuea/threat-intel-radar/actions/workflows/refresh.yml/badge.svg)

**Live dashboard:** https://prapachaiuea.github.io/threat-intel-radar/

## Why this exists

This is a companion to [`detection-as-code`](https://github.com/prapachaiuea/detection-as-code),
which has 6 Sigma rules — all watching host telemetry (Sysmon process
creation/access, Windows Security event log). This project asks: what's
actually circulating right now, and what layer does it live at?

**The honest finding, not a fabricated one:** the three feeds here
(URLhaus, Feodo Tracker, ThreatFox) report **network and file** layer
indicators — IPs, domains, URLs, hashes. `detection-as-code`'s rules are
**100% host** layer. There's no accurate way to say "this IOC would
trigger that rule" — different telemetry entirely. So instead of
faking a per-indicator correlation, this dashboard reports the honest
gap: what fraction of today's tracked activity is network vs. file vs.
host layer, which is a legitimate way to spot where a detection program's
coverage is thin.

## Feeds

All three run for free by [abuse.ch](https://abuse.ch/), no API key required:

| Feed | What it tracks |
|---|---|
| [URLhaus](https://urlhaus.abuse.ch/) | Recently reported malicious URLs |
| [Feodo Tracker](https://feodotracker.abuse.ch/) | Active botnet C2 IP addresses |
| [ThreatFox](https://threatfox.abuse.ch/) | Recent IOCs with structured threat-type/malware tagging |

Each feed is fetched independently — if one is down or rate-limited, the
report still builds from the other two and says so explicitly in the
"feed status" strip, rather than failing silently or crashing the whole
pipeline.

## How it's built

```
generate_report.py
  ├── feeds/urlhaus.py, feedotracker.py, threatfox.py   (fetch + normalize)
  ├── aggregator.py                                      (dedupe + stats)
  ├── coverage.py                                        (layer gap analysis)
  └── dashboard/template.html + style.css → docs/index.html
```

- `feeds/*.py` each expose `fetch_recent()` (live) and `parse()` (pure,
  testable) — the test suite exercises `parse()` against real recorded
  sample responses in `tests/fixtures/`, so tests are fast, deterministic,
  and don't depend on a third-party feed being reachable at CI time.
- `coverage.py` categorizes each indicator's *layer* (network/file) from
  its `ioc_type`, not from guessing what a malware family "usually does"
  — a small, complete, defensible mapping instead of a speculative one.

## CI

Two separate workflows, deliberately:

- **`tests.yml`** — runs on every push/PR, fixture-based, no network
  dependency. A PR doesn't fail because an external feed happened to be
  down.
- **`refresh.yml`** — runs daily on a schedule (+ manual trigger), hits
  the live feeds, rebuilds the dashboard, and deploys it to GitHub Pages.

## What this deliberately doesn't do (v1)

- **No history.** `docs/` is rebuilt fresh every run and isn't committed
  to git — the live page always reflects the latest refresh, but there's
  no trend-over-time view yet. That's a real v2 idea, not something
  half-built here.
- **No per-IOC rule correlation.** As explained above, that would require
  claiming a link between network indicators and host-based detection
  rules that isn't actually true.

## Running locally

```bash
pip install -r requirements.txt
python generate_report.py
```

Opens `docs/index.html` in a browser to view. Tests:

```bash
pytest -v
```

## License

MIT
