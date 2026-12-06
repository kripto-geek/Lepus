import time
import types

from lepus import run_collectors_concurrent


def fake_module(name, delay=0, results=None, error=None):
    module = types.ModuleType(f"collectors.{name}")

    def init(domain):
        if delay:
            time.sleep(delay)
        if error:
            raise error
        return results or []

    module.init = init
    return module


def test_fast_collectors_return_results_and_stats():
    modules = [
        fake_module("Alpha", results=["a.example.com"]),
        fake_module("Beta", results={"b.example.com", "a.example.com"}),
    ]
    results = run_collectors_concurrent("example.com", 5, modules)
    assert set(results) == {"a.example.com", "b.example.com"}

    import lepus
    assert lepus._collector_stats["Alpha"]["count"] == 1
    assert lepus._collector_stats["Beta"]["count"] == 2


def test_timeout_returns_before_hung_collector_finishes():
    modules = [
        fake_module("Fast", results=["fast.example.com"]),
        fake_module("Hung", delay=3, results=["late.example.com"]),
    ]
    started = time.monotonic()
    results = run_collectors_concurrent("example.com", 1, modules)
    elapsed = time.monotonic() - started

    assert elapsed < 2.0
    assert results == ["fast.example.com"]

    import lepus
    assert lepus._collector_stats["Hung"]["error"] == "timed out"
    assert lepus._collector_stats["Hung"]["count"] == 0


def test_collector_error_is_recorded_not_raised():
    modules = [fake_module("Broken", error=RuntimeError("api down"))]
    assert run_collectors_concurrent("example.com", 5, modules) == []
    import lepus
    assert "api down" in str(lepus._collector_stats["Broken"]["error"])
