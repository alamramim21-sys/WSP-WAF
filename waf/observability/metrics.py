from prometheus_client import Counter, Histogram, Gauge, generate_latest, CONTENT_TYPE_LATEST

REQUESTS = Counter("wsp_requests_total", "Requests", ["method", "verdict", "reason"])
LATENCY = Histogram("wsp_request_duration_seconds", "Latency", buckets=(0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5))
UPSTREAM = Histogram("wsp_upstream_duration_seconds", "Upstream", buckets=(0.01, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10))
ACTIVE = Gauge("wsp_active_requests", "In-flight")
ANOMALY = Histogram("wsp_anomaly_score", "Anomaly", buckets=(0, 1, 2, 3, 5, 8, 10, 15, 20, 50))
BOT = Histogram("wsp_bot_score", "Bot", buckets=(0, 10, 20, 30, 50, 70, 85, 100))
RISK = Histogram("wsp_risk_score", "Risk", buckets=(0, 20, 40, 60, 80, 90, 100))
RULE_HITS = Counter("wsp_rule_hits_total", "Rules", ["rule_id", "severity"])
CHALLENGES = Counter("wsp_challenges_total", "Challenges", ["result"])


def metrics_payload():
    return generate_latest(), CONTENT_TYPE_LATEST
