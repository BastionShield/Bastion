import asyncio
import json
import logging
import os
import re
import sqlite3
import threading
import time
from collections import deque
from contextlib import closing

try:
    from google import genai
except ImportError:
    genai = None

logger = logging.getLogger("BastionEngine")
MAX_QUEUE_SIZE = 2000
RETRY_COOLDOWN_SECONDS = 300
SUCCESS_COOLDOWN_SECONDS = 15
MAX_RETRY_ENTRIES = 4096


class Engine:
    """
    Lazy-Loaded Experimental AI Domain Classification Engine.
    - Starts strictly dormant (`client = None`, `enabled = False`, `api_key = ""`).
    - Performs ZERO automatic `GEMINI_API_KEY` environment variable or file scans on boot.
    - Initializes the Gemini client in memory ONLY when explicitly configured and enabled via the UI.
    """
    def __init__(self, guards, db_path="data/cache.db", aggression=7, model="gemini-3.5-flash-lite"):
        self.guards = guards
        self.db_path = os.path.abspath(db_path)
        self.aggression = int(aggression or 7)
        self.model = (model or "gemini-3.5-flash-lite").strip()

        self._lock = threading.RLock()
        self.enabled = False
        self.api_key = ""
        self.client = None

        self._queue = deque()
        self._queued_set = set()
        self._inflight_set = set()
        self._retry_after = {}
        self._dropped_queue_items = 0
        self.on_verdicts_changed = None
        self.on_domain_review = None
        self.operational_log = None
        self._ensure_db()

    def _get_conn(self):
        os.makedirs(os.path.dirname(self.db_path), exist_ok=True)
        conn = sqlite3.connect(self.db_path, timeout=30.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        conn.execute("PRAGMA busy_timeout=30000;")
        return conn

    def _ensure_db(self):
        try:
            with closing(self._get_conn()) as conn:
                with conn:
                    conn.execute("""
                        CREATE TABLE IF NOT EXISTS verdicts (
                            domain TEXT PRIMARY KEY,
                            category TEXT,
                            confidence INTEGER,
                            reason TEXT,
                            updated_at REAL,
                            enabled INTEGER NOT NULL DEFAULT 1
                        )
                    """)
                    conn.execute("CREATE INDEX IF NOT EXISTS idx_verdicts_updated_at ON verdicts(updated_at DESC)")
        except Exception as e:
            logger.debug("Engine verdicts table init skipped: %s", e)

    def configure_runtime(self, api_key=None, enabled=None, model=None, aggression=None):
        """
        Dynamically initializes or tears down the Gemini client in memory without a reboot.
        If `enabled` is False or `api_key` is empty, the client is destroyed and zero API calls occur.
        """
        with self._lock:
            if api_key is not None:
                self.api_key = str(api_key or "").strip()
            if enabled is not None:
                self.enabled = bool(enabled)
            if model is not None and str(model).strip():
                self.model = str(model).strip()
            if aggression is not None:
                self.aggression = max(1, min(10, int(float(aggression))))

            if not self.enabled or not self.api_key:
                self.client = None
                self._queue.clear()
                self._queued_set.clear()
                logger.info("Experimental AI Engine dormant (enabled=%s, key_configured=%s).", self.enabled, bool(self.api_key))
                return False

            if genai is None:
                self.client = None
                logger.warning("google-genai SDK is not installed; Experimental AI client remains dormant.")
                return False

            try:
                self.client = genai.Client(api_key=self.api_key)
                logger.info("Experimental AI Engine lazy-loaded in memory (model=%s, aggression=%d).", self.model, self.aggression)
                return True
            except Exception as e:
                self.client = None
                logger.error("Failed initializing Gemini client in memory: %s", e)
                return False

    def is_ready(self):
        with self._lock:
            return bool(self.enabled and self.api_key and self.client is not None)

    def runtime_status(self, *, include_secret=False):
        """Return runtime status; expose the API key only to internal callers that require it."""
        with self._lock:
            key_set = bool(self.api_key)
            status = {
                "gemini_api_key_set": key_set,
                "ai_enabled": bool(self.enabled and key_set),
                "ai_lazy_loaded": bool(self.enabled and key_set and self.client is not None),
            }
            if include_secret:
                status["gemini_api_key"] = self.api_key
            return status

    def enqueue(self, domain):
        if not self.is_ready():
            return
        clean = (domain or "").lower().strip().rstrip(".")
        if not clean or self.guards.is_protected(clean):
            return
        now = time.monotonic()
        with self._lock:
            if not (self.enabled and self.api_key and self.client is not None):
                return
            if clean in self._queued_set or clean in self._inflight_set:
                return
            retry_at = self._retry_after.get(clean, 0.0)
            if retry_at > now:
                return
            self._retry_after.pop(clean, None)
            if len(self._retry_after) > MAX_RETRY_ENTRIES:
                for expired_domain in [name for name, until in self._retry_after.items() if until <= now]:
                    self._retry_after.pop(expired_domain, None)
                while len(self._retry_after) > MAX_RETRY_ENTRIES:
                    self._retry_after.pop(next(iter(self._retry_after)))
            if len(self._queue) >= MAX_QUEUE_SIZE:
                self._dropped_queue_items += 1
                return
            self._queued_set.add(clean)
            self._queue.append(clean)

    async def process_queue_loop(self):
        while True:
            await asyncio.sleep(1.5)
            if not self.is_ready():
                with self._lock:
                    if self._queue:
                        self._queue.clear()
                        self._queued_set.clear()
                continue

            batch = []
            with self._lock:
                while self._queue and len(batch) < 15:
                    d = self._queue.popleft()
                    self._queued_set.discard(d)
                    self._inflight_set.add(d)
                    batch.append(d)

            if not batch:
                continue

            classified = set()
            try:
                classified = await asyncio.to_thread(self._evaluate_batch_sync, batch) or set()
            except Exception as e:
                logger.debug("Experimental AI batch evaluation skipped: %s", e)
            finally:
                now = time.monotonic()
                with self._lock:
                    for domain in batch:
                        self._inflight_set.discard(domain)
                        cooldown = SUCCESS_COOLDOWN_SECONDS if domain in classified else RETRY_COOLDOWN_SECONDS
                        self._retry_after[domain] = now + cooldown

    def _evaluate_batch_sync(self, domains):
        with self._lock:
            if not self.enabled or not self.api_key or self.client is None:
                return set()
            client = self.client
            model_name = self.model
            agg = self.aggression

        prompt = (
            f"Classify these DNS domains for a network firewall (aggression={agg}/10). "
            "Return a JSON array of objects with keys: domain, category (one of: legitimate, ads, tracking, telemetry, malware), "
            "confidence (0-100), reason (short), risk (one of: low, medium, high, unknown), "
            "and risk_rationale (short). Risk is advisory triage only and does not change the DNS action. "
            "Use medium or high only when supplied domain evidence supports elevated concern; use low for ordinary infrastructure, "
            "common services, or weak/ambiguous signals, and unknown when uncertain.\nDomains:\n" + "\n".join(domains)
        )
        try:
            resp = client.models.generate_content(model=model_name, contents=prompt)
            raw_txt = getattr(resp, "text", "") or ""
            m = re.search(r"\[.*\]", raw_txt, re.S)
            if not m:
                return set()
            items = json.loads(m.group(0))
            now = time.time()
            rows = []
            domain_reviews = []
            requested = set(domains)
            for item in items:
                if not isinstance(item, dict):
                    continue
                dom = str(item.get("domain") or "").lower().strip().rstrip(".")
                cat = str(item.get("category") or "legitimate").lower().strip()
                conf = max(0, min(100, int(item.get("confidence") or 0)))
                reason = str(item.get("reason") or "AI classification").strip()[:160]
                if not dom or dom not in requested or self.guards.is_protected(dom):
                    continue
                rows.append((dom, cat, conf, reason, now, 1))
                risk = str(item.get("risk") or "unknown").strip().lower()
                if risk not in {"low", "medium", "high", "unknown"}:
                    risk = "unknown"
                category_map = {
                    "legitimate": "infrastructure", "ads": "advertising", "tracking": "analytics_or_telemetry",
                    "telemetry": "analytics_or_telemetry", "malware": "suspicious",
                }
                domain_reviews.append((dom, {
                    "category": category_map.get(cat, "unknown"),
                    "risk": risk,
                    "confidence": conf,
                    "recommendation": "consider_blocking" if risk == "high" else "review",
                    "rationale": str(item.get("risk_rationale") or reason or "No rationale returned.").strip()[:500],
                    "reviewed_at": now,
                    "model": model_name[:100],
                }, cat))

            if rows:
                with closing(self._get_conn()) as conn:
                    with conn:
                        conn.executemany(
                            """
                            INSERT OR REPLACE INTO verdicts (domain, category, confidence, reason, updated_at, enabled)
                            VALUES (?, ?, ?, ?, ?, ?)
                            """,
                            rows,
                        )
                if self.operational_log is not None:
                    review_by_domain = {domain: review for domain, review, _category in domain_reviews}
                    for domain, category, confidence, reason, _updated_at, _enabled in rows:
                        review = review_by_domain.get(domain) or {}
                        self.operational_log.record_event(
                            "ai_classification",
                            f"[Experimental AI] Gemini classified {domain} as {category} ({review.get('risk', 'unknown')} risk)",
                            domain=domain,
                            details={
                                "category": category,
                                "confidence": confidence,
                                "risk": review.get("risk", "unknown"),
                                "reason": reason,
                                "risk_rationale": review.get("rationale", ""),
                                "model": model_name,
                            },
                        )
                with self._lock:
                    review_callback = self.on_domain_review if self.enabled and self.api_key and self.client is not None else None
                    review_api_key = self.api_key if review_callback else ""
                if callable(review_callback):
                    for domain, review, category in domain_reviews:
                        if category not in {"legitimate", "safe", "allow", "benign"}:
                            continue
                        try:
                            review_callback(domain, review, review_api_key, model_name, agg)
                        except Exception as callback_error:
                            logger.debug("Automatic domain review save skipped for %s: %s", domain, callback_error)
                if callable(self.on_verdicts_changed):
                    self.on_verdicts_changed()
                return {row[0] for row in rows}
            return set()
        except Exception as e:
            logger.debug("Gemini evaluation call error: %s", e)
            return set()
