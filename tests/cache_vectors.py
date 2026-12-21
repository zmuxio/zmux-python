"""Replay shared cache actions through the Python binding."""

import datetime
import json
import math
from functools import partial
from typing import Any

import zmux
from zmux import _zmux
from support import manual_clock

ERRORS = {
    "malformed-snapshot": zmux.control.CarrierCacheFormatError,
    "invalid-value": zmux.control.CarrierCacheValueError,
}


def unix_ns(text: str) -> int:
    instant = datetime.datetime.fromisoformat(text)
    elapsed = instant - datetime.datetime.fromtimestamp(0, tz=datetime.UTC)
    return (
        elapsed.days * 86400 + elapsed.seconds
    ) * 10**9 + elapsed.microseconds * 1000


class CacheVector:
    def __init__(
        self,
        wall_at: str,
        *,
        default_key: tuple[str, str, str],
        backoff: dict[str, float] | None = None,
        profile: zmux.control.CarrierRetryProfile | None = None,
        jitter_sample: float | None = None,
        tolerance: tuple[float, float] = (1e-10, 0),
    ) -> None:
        self.default_key = default_key
        self.tolerance = tolerance
        self.profile = profile
        self.jitter_sample = jitter_sample
        self.clock = manual_clock()
        self.wall = zmux.WallClock(unix_ns(wall_at))
        self.base = self.clock.domain.now()
        self.wall_start = self.wall.timestamp_ns
        self.backoff = (
            None
            if backoff is None
            else zmux.Backoff(
                backoff["min_ms"] / 1000,
                max=backoff["max_ms"] / 1000,
                jitter=backoff["jitter_down"],
                jitter_up=backoff["jitter_up"],
            )
        )
        self.saved: dict[str, bytes] = {}
        self.restart()

    def restart(self) -> None:
        self.cache = zmux.control.CarrierCache(
            clock_domain=self.clock.domain,
            wall_clock=self.wall,
            backoff=self.backoff,
            retry_profile=self.profile,
        )

    def run(self, steps: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
        observed: dict[str, dict[str, Any]] = {}
        for step in steps:
            key, kind, variant = step.get("key", self.default_key)
            match step["op"]:
                case "advance":
                    elapsed = step["ns"]
                    self.clock.advance(elapsed / 1e9)
                    self.wall.set(self.wall.timestamp_ns + elapsed)
                case "report":
                    source = self.cache.register_report_source(
                        key, kind=kind, variant=variant
                    )
                    at = step.get("at")
                    sample = zmux.control.CarrierObservation(
                        at=None
                        if at is None
                        else self.base + (unix_ns(at) - self.wall_start) / 1e9,
                        rtt=step["rtt_ns"] / 1e9 if "rtt_ns" in step else None,
                        rate=step.get("rate_bytes_per_second", 0),
                    )
                    report = partial(
                        self.cache.report,
                        source,
                        sequence=1,
                        outcome=zmux.control.CacheOutcome(
                            step["outcome"].replace("-", "_")
                        ),
                        observation=sample,
                    )
                    if self.jitter_sample is None:
                        accepted = report()
                    else:
                        accepted, _ = _zmux._with_backoff_jitter(
                            self.jitter_sample, observe=report
                        )
                    assert accepted
                case "score":
                    score = self.cache.score(key, kind=kind, variant=variant)
                    fields = score_fields(score)
                    if "as" in step:
                        observed[step["as"]] = fields
                    for field, expected in step.get("expect", {}).items():
                        actual = (
                            score.cooldown_level
                            if field == "cooldown_level"
                            else fields[field]
                        )
                        absolute, relative = self.tolerance
                        if isinstance(expected, float):
                            matches = math.isclose(
                                actual, expected, abs_tol=absolute, rel_tol=relative
                            )
                        else:
                            matches = actual == expected
                        assert matches, f"{field}: expected {expected}, got {actual}"
                case "restart":
                    self.restart()
                case "save":
                    self.saved[step["as"]] = self.cache.export()
                case "import":
                    data = (
                        step["json"].encode()
                        if "json" in step
                        else self.saved[step["from"]]
                    )
                    if "error" in step:
                        try:
                            self.cache.import_snapshot(data)
                        except ERRORS[step["error"]]:
                            pass
                        else:
                            raise AssertionError(f"expected {step['error']}")
                    else:
                        self.cache.import_snapshot(data)
                case "assert-export":
                    exported = self.cache.export()
                    if "same_as" in step:
                        assert exported == self.saved[step["same_as"]]
                    else:
                        entries = json.loads(exported)["entries"]
                        assert [
                            [r["key"], r["kind"], r["variant"]] for r in entries
                        ] == step["key_order"]
                case other:
                    raise AssertionError(other)

        return observed


def score_fields(score: zmux.control.CarrierScore) -> dict[str, Any]:
    cooldown = score.cooldown
    return {
        "score": score.score,
        "attempts": score.attempts,
        "weight": score.weight,
        "age_ns": round((score.age or 0) * 1e9),
        "cooling": cooldown is not None,
        "remaining_ms": 0 if cooldown is None else round(cooldown.remaining * 1000),
    }
