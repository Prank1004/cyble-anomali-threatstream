"""Cyble IOC feed (v4 IOC API) to native ThreatStream observables.

The IOC API filters and sorts on last_seen. An IOC Cyble sees again moves to
a newer last_seen, out of the window being read and into a later one; that is
how IOC updates reach ThreatStream.

Page-number paging is not safe here: an IOC that leaves the window between two
page requests shifts every later row up by one, and one row falls between the
pages. The API has no offset parameter, so the overlapping-offset recovery used
for alerts cannot be used. Instead every request reads the newest page below a
moving upper bound. Rows leaving the window cannot shift rows we have not read
yet, because those rows are always at the top of the next request.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Callable, Iterator

from cyble_mapping import _is_acceptable_candidate, _parse_ioc_type, _safe_tag

# Passes over one crowded second before giving up on it as unstable.
MAX_SECOND_PASSES = 3


class IocDrift(RuntimeError):
    """Rows kept appearing inside one second; the window should be replayed."""


def ioc_key(row: dict[str, Any]) -> str:
    return f"{row.get('ioc_type') or ''}|{row.get('ioc') or ''}"


def _ms_iso(ms: int) -> str:
    """The IOC API requires YYYY-MM-DDTHH:MM:SS.mmmZ."""
    value = datetime.fromtimestamp(ms / 1000, timezone.utc)
    return value.strftime("%Y-%m-%dT%H:%M:%S.") + f"{ms % 1000:03d}Z"


def _to_ms(value: str) -> int:
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    return int(parsed.timestamp() * 1000)


def iter_new_iocs(fetch: Callable[[str, str, int], list[dict[str, Any]]], start: str, end: str, limit: int,
                  before_request: Callable[[], None]) -> Iterator[list[dict[str, Any]]]:
    """Yield batches of IOCs with last_seen in [start, end], each IOC once.

    fetch(start, end, page) returns one page sorted by last_seen, newest first.
    The date filter is inclusive and takes milliseconds; Cyble stores finer
    times than that and returns last_seen in whole seconds.

    Each request reads the newest page of what is left. If the page spans
    several seconds, everything newer than its oldest second is on it, so the
    next request ends at the end of that second (read again; repeats are
    dropped). A single request is a snapshot, so IOCs leaving the window
    cannot shift unread rows out of view.

    Bulk writes put hundreds of IOCs on the same instant, which no time bound
    can split. Such a second is read page by page and re-read until a whole
    pass finds nothing new; only an IOC that is seen again during those few
    requests can move rows there, and the repeat pass picks them up.
    """
    seen: set[str] = set()

    def fresh(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        new = []
        for row in rows:
            key = ioc_key(row)
            if key not in seen:
                seen.add(key)
                new.append(row)
        return new

    def read_by_page(low: int, high: int, first: list[dict[str, Any]] | None) -> Iterator[list[dict[str, Any]]]:
        """first, when given, is page 1 of this range, already read and yielded."""
        for attempt in range(MAX_SECOND_PASSES):
            added = filled = 0
            page = 1
            while True:
                if attempt == 0 and page == 1 and first is not None:
                    rows = first
                else:
                    before_request()
                    rows = fetch(_ms_iso(low), _ms_iso(high), page)
                    new = fresh(rows)
                    added += len(new)
                    if new:
                        yield new
                filled += bool(rows)
                if len(rows) < limit:
                    break
                page += 1
            if page == 1 or (attempt and not added):
                return  # a single request is a snapshot; or a whole pass found nothing new
            if filled == 1:
                # Page 1 full, page 2 empty: usually exactly one page of rows,
                # but if one of them left in between, the next row slid onto
                # page 1. Re-reading page 1 shows it.
                before_request()
                new = fresh(fetch(_ms_iso(low), _ms_iso(high), 1))
                if not new:
                    return
                yield new
        raise IocDrift("Cyble IOCs kept shifting inside one second; the window will be replayed.")

    # Inclusive millisecond bounds. Cyble stores finer times, so a bound that
    # moves down keeps the old edge rather than leave a gap below it.
    low, high = _to_ms(start), _to_ms(end)
    while high >= low:
        before_request()
        rows = fetch(_ms_iso(low), _ms_iso(high), 1)
        new = fresh(rows)
        if new:
            yield new
        if len(rows) < limit:
            return
        oldest = min(int(row["last_seen"]) for row in rows)
        second = oldest * 1000
        crowded = sum(1 for row in rows if row["last_seen"] == oldest) >= limit // 4
        if second + 1000 < high and not crowded:
            high = second + 1000
            continue
        # A busy oldest second would be re-read on every request that ends
        # inside it; read it by page once, then continue below it.
        cut = min(max(low, second), high - 1)
        # A page that is all one second is also page 1 of that second.
        whole = all(row["last_seen"] == oldest for row in rows)
        yield from read_by_page(cut, min(second + 1000, high), rows if whole else None)
        high = cut


def _iso_seconds(value: Any) -> str | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or value <= 0:
        return None
    return datetime.fromtimestamp(value, timezone.utc).isoformat().replace("+00:00", "Z")


def _risk_severity(score: Any) -> str | None:
    if isinstance(score, bool) or not isinstance(score, (int, float)):
        return None
    if score >= 80:
        return "very-high"
    if score >= 60:
        return "high"
    if score >= 40:
        return "medium"
    return "low"


def map_ioc(row: dict[str, Any], Indicator: Any, threat_type: str, tlp: str, map_confidence: bool) -> Any | None:
    """One IOC row to an SDK Indicator. None for rows that must not be sent."""
    if row.get("is_whitelisted") is True:
        return None
    hint = _parse_ioc_type(row.get("ioc_type"))
    value = str(row.get("ioc") or "").strip()
    # Cyble lists many URLs without a scheme, e.g. 1.2.3.4:8080/bins/x.
    if hint == "url" and value and "://" not in value:
        value = "http://" + value
    value = _is_acceptable_candidate(value, hint)
    if value is None:
        return None
    tags = ["cyble_vision", "cyble_ioc"]
    for field in ("behaviour_tags", "related_malware", "related_threat_actors"):
        items = row.get(field)
        for item in items if isinstance(items, list) else []:
            tag = _safe_tag(item)
            if tag and tag not in tags:
                tags.append(tag)
    kwargs: dict[str, Any] = {
        "value": value,
        "threat_type": threat_type,
        "severity": _risk_severity(row.get("risk_score")),
        "source_created": _iso_seconds(row.get("first_seen")),
        "source_modified": _iso_seconds(row.get("last_seen")),
        "tags": tags,
        "tlp": tlp,
    }
    score = row.get("risk_score")
    if map_confidence and isinstance(score, int) and not isinstance(score, bool) and 0 <= score <= 100:
        kwargs["confidence"] = score
    indicator = Indicator(**kwargs)
    if getattr(indicator, "observable", None) is None or not getattr(indicator, "itype", None):
        return None
    return indicator
