"""Web3 / smart-contract request shielding + local threat intel chain."""
from __future__ import annotations

import hashlib
import json
import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

# Drainers / phishing patterns in tx calldata or JSON-RPC
_DRAINER = [
    r"0x095ea7b3",  # approve
    r"setApprovalForAll",
    r"increaseAllowance",
    r"permit\(",
    r"eth_sendTransaction",
    r"personal_sign",
]


@dataclass
class Web3Result:
    block: bool = False
    score: int = 0
    signals: list[str] = field(default_factory=list)


def check_web3_payload(text: str) -> Web3Result:
    r = Web3Result()
    if not text:
        return r
    hits = 0
    for pat in _DRAINER:
        if re.search(pat, text, re.I):
            hits += 1
            r.signals.append(f"web3:{pat[:24]}")
    # suspicious eth_sign + approve combo
    if hits >= 2:
        r.score = 40 + hits * 10
        r.block = r.score >= 60
    elif hits == 1:
        r.score = 25
    return r


class LocalIntelChain:
    """Append-only hash chain file for decentralized-style threat intel sharing (local/partner)."""

    def __init__(self, path: str = "data/threat_intel/chain.jsonl") -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def _last_hash(self) -> str:
        if not self.path.is_file():
            return "0" * 64
        last = "0" * 64
        with self.path.open(encoding="utf-8") as f:
            for line in f:
                if line.strip():
                    try:
                        last = json.loads(line)["hash"]
                    except Exception:
                        continue
        return last

    def append(self, kind: str, value: str, score: int, source: str = "local") -> dict[str, Any]:
        prev = self._last_hash()
        payload = {
            "ts": int(time.time()),
            "kind": kind,
            "value": value,
            "score": score,
            "source": source,
            "prev": prev,
        }
        body = json.dumps(payload, sort_keys=True)
        payload["hash"] = hashlib.sha256((prev + body).encode()).hexdigest()
        with self.path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(payload) + "\n")
        return payload
