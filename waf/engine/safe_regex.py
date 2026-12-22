"""ReDoS-safe regex matching.

Priority:
  1. google-re2 (if installed) — linear time
  2. `regex` module with timeout
  3. stdlib re run in a thread with hard timeout
"""
from __future__ import annotations

import re
import time
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FuturesTimeout
from typing import Any

_ENGINE = "stdlib"
_re2 = None
_regex = None

try:
    import re2 as _re2  # type: ignore
    _ENGINE = "re2"
except Exception:
    try:
        import regex as _regex  # type: ignore
        _ENGINE = "regex"
    except Exception:
        pass

_pool = ThreadPoolExecutor(max_workers=4)


class SafeRegex:
    def __init__(self, pattern: str, flags: int = re.I | re.DOTALL, timeout_ms: int = 50):
        self.pattern = pattern
        self.timeout_ms = max(5, int(timeout_ms))
        self._engine = _ENGINE
        self._rx: Any = None

        if _ENGINE == "re2" and _re2 is not None:
            re2_flags = 0
            try:
                if flags & re.I:
                    re2_flags |= _re2.IGNORECASE
                if flags & re.DOTALL:
                    re2_flags |= getattr(_re2, "DOTALL", 0)
                self._rx = _re2.compile(pattern, re2_flags)
            except Exception:
                self._engine = "stdlib"
                self._rx = re.compile(pattern, flags)
        elif _ENGINE == "regex" and _regex is not None:
            try:
                self._rx = _regex.compile(pattern, flags)
            except Exception:
                self._engine = "stdlib"
                self._rx = re.compile(pattern, flags)
        else:
            self._engine = "stdlib"
            self._rx = re.compile(pattern, flags)

    def search(self, text: str, max_len: int = 100_000, hard_cap: int = 4_000_000) -> bool:
        """Scan the WHOLE input (up to hard_cap) in overlapping windows.

        Previously only text[:max_len] was inspected, so an attacker could pad
        with junk and put the payload after the first 100KB (WAF padding bypass).
        """
        if not text:
            return False
        if len(text) <= max_len:
            return self._search_window(text)
        text = text[:hard_cap]
        overlap = 4096
        step = max_len - overlap
        for i in range(0, len(text), step):
            if self._search_window(text[i:i + max_len]):
                return True
            if i + max_len >= len(text):
                break
        return False

    def _search_window(self, sample: str) -> bool:
        timeout_s = self.timeout_ms / 1000.0

        if self._engine == "re2":
            try:
                return self._rx.search(sample) is not None
            except Exception:
                return False

        if self._engine == "regex":
            try:
                return self._rx.search(sample, timeout=timeout_s) is not None
            except TimeoutError:
                return False
            except Exception:
                return False

        # stdlib — hard timeout via thread
        def _run():
            try:
                return self._rx.search(sample) is not None
            except Exception:
                return False

        fut = _pool.submit(_run)
        try:
            return bool(fut.result(timeout=timeout_s))
        except FuturesTimeout:
            return False
        except Exception:
            return False


def engine_name() -> str:
    return _ENGINE
