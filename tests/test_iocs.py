import random
import sys
import unittest
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "source"))

from cyble_iocs import IocDrift, _ms_iso, iter_new_iocs, map_ioc  # noqa: E402


START_MS = 1_797_930_000_000  # 2026-12-22T09:00:00Z
END_MS = START_MS + 600_000


def _ms(value: str) -> int:
    return int(datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp() * 1000)


class FakeIocApi:
    """Behaves like the v4 IOC API: inclusive ms filter, newest first, page numbers.

    Rows inside one second come back in a random order on every request. Before
    each request some IOCs are "seen again" and leave the window, which is what
    shifts rows between page-number requests in the real API.
    """

    def __init__(self, rows: dict[str, float], seed: int, moves_per_request: int, stable_ties: bool = False) -> None:
        self.stable_ties = stable_ties
        self.rows = dict(rows)
        self.random = random.Random(seed)
        self.moves = moves_per_request
        self.left: set[str] = set()
        self.requests = 0

    def fetch(self, start: str, end: str, page: int, limit: int = 100) -> list[dict]:
        self.requests += 1
        for value in self.random.sample(sorted(self.rows), min(self.moves, len(self.rows))):
            self.rows[value] = END_MS + 60_000  # last_seen is now, after the window
            self.left.add(value)
        low, high = _ms(start), _ms(end)
        matched = [(ms, value) for value, ms in self.rows.items() if low <= ms <= high]
        if self.stable_ties:
            matched.sort(key=lambda item: (item[0], item[1]), reverse=True)
        else:
            self.random.shuffle(matched)
            matched.sort(key=lambda item: item[0], reverse=True)
        chunk = matched[(page - 1) * limit:page * limit]
        return [{"ioc": value, "ioc_type": "Domain", "last_seen": int(ms // 1000)} for ms, value in chunk]


def _rows(rng: random.Random, count: int) -> dict[str, float]:
    """Cyble stores last_seen finer than a millisecond; bursts share one second."""
    rows = {}
    for index in range(count):
        if index % 3 == 0:
            ms = START_MS + 300_000 + rng.random() * 1000  # a burst: many IOCs in one second
        else:
            ms = START_MS + rng.random() * 600_000
        rows[f"ioc{index}.example"] = ms
    return rows


class PagingTest(unittest.TestCase):
    def collect(self, api: FakeIocApi) -> list[str]:
        out = []
        for batch in iter_new_iocs(api.fetch, _ms_iso(START_MS), _ms_iso(END_MS), 100, lambda: None):
            out.extend(row["ioc"] for row in batch)
        return out

    def test_every_ioc_that_stays_in_the_window_is_read_once(self):
        for seed in range(25):
            rng = random.Random(seed)
            rows = _rows(rng, 1200)
            api = FakeIocApi(rows, seed, moves_per_request=3)
            got = self.collect(api)
            self.assertEqual(len(got), len(set(got)), f"seed {seed}: an IOC was sent twice")
            stayed = set(rows) - api.left
            self.assertEqual(stayed - set(got), set(), f"seed {seed}: IOCs were skipped")

    def test_page_number_paging_loses_rows_under_the_same_drift(self):
        # The approach this replaces, kept here to show the test can see the bug.
        lost = 0
        for seed in range(25):
            rows = _rows(random.Random(seed), 1200)
            api = FakeIocApi(rows, seed, moves_per_request=3)
            got, page = set(), 1
            while True:
                batch = api.fetch(_ms_iso(START_MS), _ms_iso(END_MS), page)
                got.update(row["ioc"] for row in batch)
                if len(batch) < 100:
                    break
                page += 1
            lost += len(set(rows) - api.left - got)
        self.assertGreater(lost, 0)

    def test_bulk_write_sharing_one_instant_is_read_whole(self):
        for seed in range(10):
            rng = random.Random(seed)
            rows = _rows(rng, 300)
            rows.update({f"bulk{i}.example": START_MS + 120_993.4 for i in range(250)})
            rows.update({f"edge{i}.example": START_MS + 200_000.0 for i in range(120)})
            api = FakeIocApi(rows, seed, moves_per_request=2, stable_ties=True)
            got = self.collect(api)
            self.assertEqual(len(got), len(set(got)))
            self.assertEqual(set(rows) - api.left - set(got), set(), f"seed {seed}: IOCs were skipped")

    def test_quiet_source_is_read_with_few_requests(self):
        rows = {f"ioc{i}.example": START_MS + i * 1500.5 for i in range(400)}
        api = FakeIocApi(rows, 1, moves_per_request=0)
        self.assertEqual(sorted(self.collect(api)), sorted(rows))
        self.assertLessEqual(api.requests, 6)

    def test_unstable_second_is_reported_as_drift(self):
        class Endless:
            count = 0

            def fetch(self, start, end, page):
                self.count += 1
                return [{"ioc": f"x{self.count}-{i}", "ioc_type": "Domain", "last_seen": START_MS // 1000 + 5}
                        for i in range(100 if page == 1 else 3)]

        with self.assertRaises(IocDrift):
            for _ in iter_new_iocs(Endless().fetch, _ms_iso(START_MS), _ms_iso(END_MS), 100, lambda: None):
                pass


class FakeIndicator:
    def __init__(self, **kwargs):
        self.__dict__.update(kwargs)
        self.observable = kwargs["value"]
        self.itype = "mal_url"


class MappingTest(unittest.TestCase):
    row = {"ioc": "bad.example.com:8080/bins/x", "ioc_type": "URL", "first_seen": 1797000000, "last_seen": 1797930000,
           "risk_score": 75, "behaviour_tags": ["Malware Distribution"], "related_malware": ["Mozi"],
           "related_threat_actors": [], "is_whitelisted": False}

    def test_url_without_scheme_gets_one_and_score_becomes_confidence(self):
        indicator = map_ioc(self.row, FakeIndicator, "malware", "amber", True)
        self.assertEqual(indicator.value, "http://bad.example.com:8080/bins/x")
        self.assertEqual(indicator.confidence, 75)
        self.assertEqual(indicator.severity, "high")
        self.assertEqual(indicator.tags, ["cyble_vision", "cyble_ioc", "malware_distribution", "mozi"])
        self.assertEqual(indicator.source_modified, "2026-12-22T09:00:00Z")

    def test_confidence_can_be_left_out(self):
        self.assertFalse(hasattr(map_ioc(self.row, FakeIndicator, "malware", "amber", False), "confidence"))

    def test_whitelisted_and_private_values_are_not_sent(self):
        self.assertIsNone(map_ioc(dict(self.row, is_whitelisted=True), FakeIndicator, "malware", "amber", True))
        self.assertIsNone(map_ioc(dict(self.row, ioc="10.0.0.1", ioc_type="IPv4"), FakeIndicator, "malware",
                                  "amber", True))


if __name__ == "__main__":
    unittest.main()
