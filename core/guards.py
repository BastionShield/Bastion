import json
import os
import re
import sqlite3
import threading
import logging
from contextlib import closing
from core.domain_utils import extract_domain_parts

logger = logging.getLogger("BastionGuards")

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def normalize_group_ids(group_ids=None, group_id=None):
    """Normalizes any group_ids list/set/JSON string or single group_id into a non-empty sorted list of ints (min 1 -> [1])."""
    out = set()
    if group_ids is not None:
        if isinstance(group_ids, str):
            s = group_ids.strip()
            if s.startswith("["):
                try:
                    parsed = json.loads(s)
                    if isinstance(parsed, list):
                        for x in parsed:
                            try:
                                v = int(x)
                                if v > 0:
                                    out.add(v)
                            except (ValueError, TypeError):
                                pass
                except Exception:
                    pass
            else:
                for part in s.split(","):
                    part = part.strip()
                    if part:
                        try:
                            v = int(part)
                            if v > 0:
                                out.add(v)
                        except (ValueError, TypeError):
                            pass
        elif isinstance(group_ids, (list, tuple, set)):
            for x in group_ids:
                try:
                    v = int(x)
                    if v > 0:
                        out.add(v)
                except (ValueError, TypeError):
                    pass
    if not out and group_id is not None:
        try:
            v = int(group_id)
            if v > 0:
                out.add(v)
        except (ValueError, TypeError):
            pass
    if not out:
        out.add(1)
    return sorted(out)


class Guards:
    def __init__(self, never_block_path=None):
        if not never_block_path:
            never_block_path = os.path.join(BASE_DIR, "data", "never_block.txt")
        elif not os.path.isabs(never_block_path):
            never_block_path = os.path.join(BASE_DIR, never_block_path)

        self.never_block_path = never_block_path
        self._lock = threading.RLock()
        self.never_block_domains = set()    # Kept synced with global (1 in group_ids) "allow" patterns
        self.custom_rules = {}              # pattern -> {"pattern", "group_ids": list[int], "type", "rule_action", "source"}
        self._compiled_regexes = {}         # pattern -> compiled re.Pattern
        self._custom_rule_snapshot = {"allow": {}, "block": {}}

        # Critical OS / connectivity / cloud-core roots that AI can NEVER block (even exact subdomains)
        self.hard_whitelists = {
            "apple.com", "icloud.com", "microsoft.com", "windows.com",
            "google.com", "googleapis.com", "gstatic.com", "github.com",
            "cloudflare.com", "amazon.com", "aws.amazon.com", "azure.com",
            "microsoftonline.com", "live.com", "office.com", "update.microsoft.com"
        }

        # Dedicated pure ad-tech, telemetry, and tracking roots that ARE safe to wildcard at the apex
        self.safe_adtech_apex = {
            "amazon-adsystem.com",
            "doubleclick.net",
            "googlesyndication.com",
            "googleadservices.com",
            "google-analytics.com",
            "googletagmanager.com",
            "adnxs.com",
            "criteo.com",
            "criteo.net",
            "rubiconproject.com",
            "pubmatic.com",
            "openx.net",
            "casalemedia.com",
            "indexww.com",
            "taboola.com",
            "outbrain.com",
            "scorecardresearch.com",
            "quantserve.com",
            "omtrdc.net",
            "demdex.net",
            "2o7.net",
            "chartbeat.com",
            "chartbeat.net",
            "hotjar.com",
            "mixpanel.com",
            "segment.io",
            "segment.com",
            "amplitude.com",
            "appsflyer.com",
            "adjust.com",
            "branch.io",
            "braze.com",
            "appboy.com",
            "kochava.com",
            "mopub.com",
            "unityads.unity3d.com",
            "applovin.com",
            "vungle.com",
            "inmobi.com",
            "smaato.net",
            "smartadserver.com",
            "teads.tv",
            "sharethrough.com",
            "triplelift.com",
            "sovrn.com",
            "lijit.com",
            "media.net",
            "zedo.com",
            "serving-sys.com",
            "sizmek.com",
            "flashtalking.com",
            "innovid.com",
            "moatads.com",
            "adsrvr.org",
            "mathtag.com",
            "rlcdn.com",
            "liveramp.com",
            "bluekai.com",
            "krxd.net",
            "exelator.com",
            "bidswitch.net",
            "contextweb.com",
            "turn.com",
            "tapad.com",
            "lotame.com",
            "crwdcntrl.net",
            "eyeota.net",
            "tremorhub.com",
            "spotxchange.com",
            "freewheel.tv",
            "fwmrm.net",
            "springserve.com",
            "gumgum.com",
            "yieldmo.com",
            "kargo.com",
            "nativo.com",
            "revcontent.com",
            "mgid.com",
            "adform.net",
            "adroll.com",
            "perfectaudience.com",
            "steelhousemedia.com",
            "awin1.com",
            "cj.com",
            "emjcd.com",
            "impactradius.com",
            "linksynergy.com",
            "rakuten.com",
            "shareasale.com",
            "skimresources.com",
            "viglink.com",
            "yandex.ru",
            "mc.yandex.ru",
            "appmetrica.yandex.net",
        }

        self.protected_wildcard_apex = {
            "facebook.com", "fb.com", "fbcdn.net", "fbsbx.com", "messenger.com",
            "instagram.com", "cdninstagram.com", "whatsapp.com", "whatsapp.net",
            "threads.net", "meta.com", "oculus.com",
            "twitter.com", "x.com", "twimg.com", "t.co",
            "tiktok.com", "tiktokv.com", "tiktokcdn.com", "bytedance.com",
            "reddit.com", "redd.it", "redditmedia.com", "redditstatic.com",
            "snapchat.com", "sc-cdn.net", "discord.com", "discordapp.com", "discord.gg",
            "linkedin.com", "licdn.com", "pinterest.com", "pinimg.com",
            "telegram.org", "t.me", "signal.org", "tumblr.com", "quora.com",
            "twitch.tv", "ttvnw.net",
            "apple.com", "icloud.com", "mzstatic.com", "cdn-apple.com", "apple-dns.net",
            "google.com", "googleapis.com", "gstatic.com", "googleusercontent.com",
            "googlevideo.com", "youtube.com", "ytimg.com", "youtu.be",
            "android.com", "gvt1.com", "gvt2.com",
            "microsoft.com", "windows.com", "windowsupdate.com", "live.com",
            "office.com", "office365.com", "microsoftonline.com", "msn.com",
            "bing.com", "xbox.com", "xboxlive.com", "skype.com",
            "sharepoint.com", "onedrive.com", "visualstudio.com",
            "github.com", "githubusercontent.com", "gitlab.com", "bitbucket.org",
            "mozilla.org", "firefox.com", "ubuntu.com", "canonical.com",
            "debian.org", "archlinux.org",
            "cloudflare.com", "cloudflare.net", "cloudflareinsights.com",
            "pages.dev", "workers.dev",
            "amazonaws.com", "aws.amazon.com", "cloudfront.net",
            "azure.com", "azureedge.net", "msecnd.net",
            "fastly.net", "fastlylb.net",
            "akamai.net", "akamaiedge.net", "akamaized.net", "akadns.net",
            "edgekey.net", "edgesuite.net",
            "jsdelivr.net", "unpkg.com", "cdnjs.com", "stackpathdns.com",
            "bunnycdn.com", "b-cdn.net",
            "vercel.app", "vercel.com", "netlify.app", "netlify.com",
            "herokuapp.com", "heroku.com", "digitalocean.com", "linode.com",
            "vultr.com", "oracle.com", "oraclecloud.com", "ibm.com",
            "salesforce.com", "force.com", "zendesk.com",
            "intercom.io", "intercomcdn.com", "datadoghq.com", "sentry.io",
            "newrelic.com", "okta.com", "auth0.com", "onelogin.com", "duo.com",
            "netflix.com", "nflxvideo.net", "nflximg.net", "nflxso.net",
            "spotify.com", "scdn.co", "hulu.com", "hulustream.com",
            "disneyplus.com", "bamgrid.com", "hbomax.com", "max.com",
            "warnermediacdn.com", "primevideo.com", "peacocktv.com",
            "paramountplus.com", "crunchyroll.com", "plex.tv", "plex.direct",
            "roku.com", "sonos.com",
            "steampowered.com", "steamcommunity.com", "steamstatic.com",
            "epicgames.com", "unrealengine.com", "ea.com",
            "battle.net", "blizzard.com", "riotgames.com",
            "playstation.com", "playstation.net", "nintendo.com", "nintendo.net",
            "roblox.com", "rbxcdn.com",
            "amazon.com", "media-amazon.com", "ssl-images-amazon.com",
            "ebay.com", "ebayimg.com", "walmart.com", "target.com",
            "bestbuy.com", "etsy.com", "shopify.com", "shopifycdn.com",
            "paypal.com", "paypalobjects.com", "stripe.com", "stripecdn.com",
            "square.com", "squareup.com", "venmo.com", "cash.app",
            "coinbase.com", "robinhood.com",
            "chase.com", "bankofamerica.com", "wellsfargo.com",
            "capitalone.com", "americanexpress.com", "visa.com", "mastercard.com",
            "intuit.com", "turbotax.com",
            "adobe.com", "adobelogin.com", "typekit.net",
            "dropbox.com", "dropboxusercontent.com", "box.com",
            "slack.com", "slack-edge.com", "zoom.us", "zoomgov.com",
            "notion.so", "atlassian.com", "atlassian.net", "trello.com",
            "canva.com", "figma.com",
            "openai.com", "chatgpt.com", "anthropic.com", "claude.ai",
            "yahoo.com", "yimg.com", "aol.com", "proton.me", "protonmail.com",
            "ring.com", "nest.com", "wyze.com", "arlo.com", "ecobee.com",
            "philips-hue.com", "meethue.com", "samsung.com", "samsungcloud.com",
            "lgthinq.com", "home-assistant.io", "ui.com", "ubnt.com",
        }

        self.load_never_block()

    @staticmethod
    def classify_pattern(pattern):
        p = (pattern or "").strip()
        if not p:
            return "Exact"
        if (
            p.startswith("^")
            or p.endswith("$")
            or ".*" in p
            or ".+" in p
            or "\\." in p
            or "(" in p
            or ")" in p
            or "[" in p
            or "]" in p
            or "?" in p
            or "+" in p
        ):
            return "Regex"
        if p.startswith("*."):
            return "Wildcard"
        return "Exact"

    @staticmethod
    def validate_pattern(pattern):
        p = (pattern or "").strip()
        if not p:
            return False, "Pattern cannot be empty"
        ptype = Guards.classify_pattern(p)
        if ptype == "Regex":
            try:
                re.compile(p, re.IGNORECASE)
            except re.error as e:
                return False, f"Invalid regular expression: {e}"
        return True, ptype

    def _register_rule_memory(self, pattern, rule_action="allow", source="Saved Override", group_id=None, group_ids=None,
                              rebuild_snapshot=True):
        p = (pattern or "").strip()
        if not p or p.startswith("#"):
            return
        ptype = self.classify_pattern(p)
        key = p if ptype == "Regex" else p.lower().rstrip(".")
        gids = normalize_group_ids(group_ids=group_ids, group_id=group_id)
        act = "block" if str(rule_action).lower() == "block" else "allow"

        existing = self.custom_rules.get(key)
        final_source = (
            source
            if not existing or existing.get("source") in ("never_block.txt", "Saved Override")
            else existing.get("source")
        )
        if source and source not in ("never_block.txt", "Saved Override"):
            final_source = source

        self.custom_rules[key] = {
            "pattern": key,
            "group_id": gids[0],
            "group_ids": gids,
            "group_ids_set": set(gids),
            "type": ptype,
            "rule_action": act,
            "action": act,
            "source": final_source or "Manual Override",
        }

        if 1 in gids and act == "allow":
            self.never_block_domains.add(key)
        else:
            self.never_block_domains.discard(key)

        if ptype == "Regex":
            try:
                self._compiled_regexes[key] = re.compile(key, re.IGNORECASE)
            except re.error as e:
                logger.warning("Skipping invalid regex in custom rules '%s': %s", key, e)
        else:
            self._compiled_regexes.pop(key, None)

        if rebuild_snapshot:
            self._rebuild_custom_rule_snapshot_locked()

    def _rebuild_custom_rule_snapshot_locked(self):
        """Compile action/group indexes and publish one query-safe snapshot."""
        snapshot = {"allow": {}, "block": {}}
        for order, (pattern, meta) in enumerate(self.custom_rules.items()):
            action = meta.get("rule_action", "allow")
            if action not in snapshot:
                continue
            compiled = self._compiled_regexes.get(pattern)
            for raw_gid in meta.get("group_ids_set", {1}):
                gid = int(raw_gid)
                scope = snapshot[action].setdefault(
                    gid, {"suffixes": {}, "regexes": []}
                )
                if compiled is not None:
                    scope["regexes"].append((order, pattern, meta, compiled))
                else:
                    suffix = pattern[2:] if pattern.startswith("*.") else pattern
                    scope["suffixes"].setdefault(suffix, []).append((order, pattern, meta))

        self._custom_rule_snapshot = {
            action: {
                gid: {
                    "suffixes": {
                        suffix: tuple(entries)
                        for suffix, entries in scope["suffixes"].items()
                    },
                    "regexes": tuple(scope["regexes"]),
                }
                for gid, scope in action_scopes.items()
            }
            for action, action_scopes in snapshot.items()
        }

    def load_never_block(self):
        with self._lock:
            candidate_paths = [
                self.never_block_path,
                os.path.join(BASE_DIR, "data", "never_block.txt"),
                os.path.abspath("data/never_block.txt"),
            ]
            for path in candidate_paths:
                if os.path.exists(path):
                    try:
                        with open(path, "r", encoding="utf-8") as f:
                            for line in f:
                                raw = line.strip()
                                if raw and not raw.startswith("#"):
                                    norm_k = raw if self.classify_pattern(raw) == "Regex" else raw.lower().rstrip(".")
                                    if norm_k not in self.custom_rules:
                                        self._register_rule_memory(raw, rule_action="allow", source="Saved Override", group_ids=[1])
                    except Exception as e:
                        logger.error(f"Failed to load {path}: {e}")

    def load_saved_rules(self, db_path, resolve_group_id=None):
        """
        Load the dashboard's saved Allow/Block rules (`whitelist_entries`) into memory.

        Must run before the DNS listeners start: `never_block.txt` holds only
        global Allow rules, so Block and group-scoped rules exist only here.
        Read-only with respect to both the database and `never_block.txt`.
        `resolve_group_id` maps a stored group ID to an existing group ID or None.
        Returns the number of rules loaded.
        """
        if not os.path.exists(db_path):
            return 0
        with closing(sqlite3.connect(db_path, timeout=30.0)) as conn:
            conn.row_factory = sqlite3.Row
            if not conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='whitelist_entries'"
            ).fetchone():
                return 0
            rows = [dict(r) for r in conn.execute("SELECT * FROM whitelist_entries").fetchall()]

        # Older schemas may lack columns or hold one row per (pattern, group).
        saved = {}
        for row in rows:
            pattern = str(row.get("pattern") or "").strip()
            if not pattern or pattern.startswith("#"):
                continue
            gids = normalize_group_ids(group_ids=row.get("group_ids"), group_id=row.get("group_id"))
            if pattern in saved:
                saved[pattern]["group_ids"].update(gids)
            else:
                saved[pattern] = {
                    "rule_action": row.get("rule_action") or "allow",
                    "source": row.get("source") or "Saved Override",
                    "group_ids": set(gids),
                }

        loaded = 0
        with self._lock:
            try:
                for pattern, rule in saved.items():
                    ok, info = self.validate_pattern(pattern)
                    if not ok:
                        logger.warning("Skipping invalid saved rule '%s': %s", pattern, info)
                        continue
                    gids = rule["group_ids"]
                    if resolve_group_id is not None:
                        # Same fallback as the dashboard: no surviving group means 'All'.
                        gids = {g for g in map(resolve_group_id, gids) if g is not None}
                    self._register_rule_memory(
                        pattern,
                        rule_action=rule["rule_action"],
                        source=rule["source"],
                        group_ids=sorted(gids) or [1],
                        rebuild_snapshot=False,
                    )
                    loaded += 1
            finally:
                self._rebuild_custom_rule_snapshot_locked()
        return loaded

    def _persist_to_disk(self):
        try:
            os.makedirs(os.path.dirname(os.path.abspath(self.never_block_path)), exist_ok=True)
            allow_pats = sorted(
                meta["pattern"]
                for pat, meta in self.custom_rules.items()
                if 1 in meta.get("group_ids_set", {1}) and meta.get("rule_action") == "allow"
            )
            with open(self.never_block_path, "w", encoding="utf-8") as f:
                for pat in allow_pats:
                    f.write(f"{pat}\n")
        except Exception as e:
            logger.error(f"Failed to write never_block.txt: {e}")

    def set_custom_rule(self, domain, rule_action="allow", source="Manual Override", group_id=None, group_ids=None):
        raw = (domain or "").strip()
        if not raw:
            return False, "Empty pattern"

        ok, info = self.validate_pattern(raw)
        if not ok:
            return False, info

        ptype = info
        key = raw if ptype == "Regex" else raw.lower().rstrip(".")
        gids = normalize_group_ids(group_ids=group_ids, group_id=group_id)
        act = "block" if str(rule_action).lower() == "block" else "allow"

        with self._lock:
            self._register_rule_memory(key, rule_action=act, source=source, group_ids=gids)
            self._persist_to_disk()

        logger.info(f"Custom Domain Rule set: '{key}' (group_ids={gids}) -> {act.upper()} ({ptype})")
        return True, key

    def add_never_block(self, domain, source="Manual Override", group_id=1, group_ids=None):
        return self.set_custom_rule(domain, rule_action="allow", source=source, group_id=group_id, group_ids=group_ids)

    def remove_custom_rule(self, domain, group_id=None):
        raw = (domain or "").strip()
        if not raw:
            return
        with self._lock:
            to_remove = [
                pat for pat in list(self.custom_rules.keys())
                if pat == raw or pat.lower() == raw.lower().rstrip(".")
            ]
            for pat in to_remove:
                self.custom_rules.pop(pat, None)
                self._compiled_regexes.pop(pat, None)
                self.never_block_domains.discard(pat)
            if to_remove:
                self._rebuild_custom_rule_snapshot_locked()
            self._persist_to_disk()
            logger.info(f"Removed custom domain rule '{raw}'.")

    def remove_never_block(self, domain):
        self.remove_custom_rule(domain)

    def get_entries(self):
        with self._lock:
            self.load_never_block()
            out = []
            for pat in sorted(self.custom_rules.keys(), key=lambda x: x.lower()):
                meta = self.custom_rules[pat]
                gids = normalize_group_ids(group_ids=meta.get("group_ids"), group_id=meta.get("group_id"))
                out.append({
                    "pattern": pat,
                    "group_id": gids[0],
                    "group_ids": gids,
                    "type": meta.get("type") or self.classify_pattern(pat),
                    "rule_action": meta.get("rule_action", "allow"),
                    "action": meta.get("rule_action", "allow"),
                    "source": meta.get("source") or "Manual Override",
                })
            return out

    def _registered_domain(self, domain):
        clean = domain.lower().strip().rstrip(".").lstrip("*.")
        ext = extract_domain_parts(clean)
        if ext.domain and ext.suffix:
            return f"{ext.domain}.{ext.suffix}", ext.subdomain
        return clean, ""

    def _pattern_matches(self, pat, clean_dom, raw_dom):
        compiled = self._compiled_regexes.get(pat)
        if compiled is not None:
            return bool(compiled.search(clean_dom) or compiled.search(raw_dom))
        pat_lower = pat.lower()
        if pat_lower.startswith("*."):
            w_base = pat_lower[2:]
            return clean_dom == w_base or clean_dom.endswith("." + w_base)
        return clean_dom == pat_lower or clean_dom.endswith("." + pat_lower)

    def _find_indexed_rule(self, action, clean_dom, raw_dom, scope_ids):
        """Return the earliest matching rule across the requested group scopes."""
        action_scopes = self._custom_rule_snapshot.get(action, {})
        if not action_scopes or not scope_ids:
            return None

        suffixes = []
        labels = clean_dom.split(".") if clean_dom else []
        for index in range(len(labels)):
            suffixes.append(".".join(labels[index:]))

        best = None
        for gid in scope_ids:
            scope = action_scopes.get(gid)
            if not scope:
                continue
            indexed_suffixes = scope["suffixes"]
            for suffix in suffixes:
                for candidate in indexed_suffixes.get(suffix, ()):
                    if best is None or candidate[0] < best[0]:
                        best = (candidate[0], candidate[2], gid)
            for order, pattern, meta, compiled in scope["regexes"]:
                if best is not None and order >= best[0]:
                    continue
                if compiled.search(clean_dom) or compiled.search(raw_dom):
                    best = (order, meta, gid)
        return best

    def is_builtin_protected(self, domain):
        """True for the root name and for names under a built-in `hard_whitelists` entry."""
        clean_dom = (domain or "").lower().strip().rstrip(".").lstrip("*.")
        if not clean_dom:
            return True
        # A registered-domain extraction is unnecessary here: every hard
        # whitelist entry is already handled by the exact/suffix checks below.
        if clean_dom in self.hard_whitelists:
            return True
        dot_idx = clean_dom.find(".")
        while dot_idx != -1:
            if clean_dom[dot_idx + 1:] in self.hard_whitelists:
                return True
            dot_idx = clean_dom.find(".", dot_idx + 1)
        return False

    def match_custom_allow_only(self, domain, active_group_ids=None, group_names_by_id=None, include_builtin=True):
        if include_builtin and self.is_builtin_protected(domain):
            return True, "Hardcoded Safety Guard"

        raw_dom = (domain or "").lower().strip().rstrip(".")
        if not raw_dom:
            return False, None

        clean_dom = raw_dom.lstrip("*.")
        gids = {int(x) for x in active_group_ids} if active_group_ids else {1}
        specific_gids = gids - {1}
        gmap = group_names_by_id or {}

        if specific_gids:
            match = self._find_indexed_rule("allow", clean_dom, raw_dom, sorted(specific_gids))
            if match is not None:
                _, _, first_gid = match
                glabel = gmap.get(first_gid) or f"Group #{first_gid}"
                return True, f"Custom Allow ({glabel})"

        if 1 in gids:
            match = self._find_indexed_rule("allow", clean_dom, raw_dom, (1,))
            if match is not None:
                _, meta, _ = match
                return True, meta.get("source") or "Custom Allow (All)"

        return False, None

    def match_custom_block_only(self, domain, active_group_ids=None, group_names_by_id=None):
        raw_dom = (domain or "").lower().strip().rstrip(".")
        if not raw_dom:
            return False, None

        clean_dom = raw_dom.lstrip("*.")
        gids = {int(x) for x in active_group_ids} if active_group_ids else {1}
        specific_gids = gids - {1}
        gmap = group_names_by_id or {}

        if specific_gids:
            match = self._find_indexed_rule("block", clean_dom, raw_dom, sorted(specific_gids))
            if match is not None:
                _, _, first_gid = match
                glabel = gmap.get(first_gid) or f"Group #{first_gid}"
                return True, f"Custom Rule ({glabel})"

        if 1 in gids:
            match = self._find_indexed_rule("block", clean_dom, raw_dom, (1,))
            if match is not None:
                return True, "Custom Domain Rule"

        return False, None

    def match_custom_rule(self, domain, active_group_ids=None, group_names_by_id=None):
        is_allow, allow_src = self.match_custom_allow_only(domain, active_group_ids, group_names_by_id)
        if is_allow:
            return "allow", allow_src
        is_block, block_src = self.match_custom_block_only(domain, active_group_ids, group_names_by_id)
        if is_block:
            return "block", block_src
        return None, None

    def is_protected(self, domain, active_group_ids=None):
        is_allow, _ = self.match_custom_allow_only(domain, active_group_ids=active_group_ids)
        return is_allow

    def is_overbroad_wildcard(self, rule, aggression=7):
        rule = (rule or "").lower().strip().rstrip(".")
        if not rule.startswith("*."):
            return False, ""

        base = rule[2:]
        if not base or "." not in base:
            return True, "malformed or TLD-level wildcard"

        registered_domain, subdomain = self._registered_domain(base)
        labels = [p for p in base.split(".") if p]

        if (
            registered_domain in self.protected_wildcard_apex
            or base in self.protected_wildcard_apex
            or registered_domain in self.hard_whitelists
            or base in self.hard_whitelists
        ):
            return True, f"protected apex domain ({registered_domain})"

        with self._lock:
            for nb in self.never_block_domains:
                if nb in self._compiled_regexes:
                    if self._compiled_regexes[nb].search(base):
                        return True, f"conflicts with never-block regex ({nb})"
                    continue
                nb_clean = nb.lower().lstrip("*.")
                if nb_clean == base or nb_clean.endswith("." + base) or base.endswith("." + nb_clean):
                    return True, f"conflicts with never-block override ({nb})"

        if registered_domain in self.safe_adtech_apex or base in self.safe_adtech_apex:
            return False, ""

        is_apex_wildcard = (len(labels) <= 2) or (not subdomain)
        if is_apex_wildcard and int(aggression) <= 8:
            return True, f"unverified apex wildcard (*.{registered_domain}) forbidden at aggression {aggression}/10"

        return False, ""

    def sanitize_ai_rule(self, queried_domain, proposed_rule, aggression=7):
        q_dom = (queried_domain or "").lower().strip().rstrip(".")
        rule = (proposed_rule or q_dom).lower().strip().rstrip(".")

        if not rule.startswith("*."):
            return q_dom, False, ""

        base = rule[2:]
        if not (q_dom == base or q_dom.endswith("." + base)):
            return q_dom, True, f"wildcard '{rule}' does not match queried host '{q_dom}'"

        registered_domain, _ = self._registered_domain(base)
        if registered_domain in self.safe_adtech_apex:
            apex_wildcard = f"*.{registered_domain}"
            with self._lock:
                conflicts_nb = any(
                    (nb in self._compiled_regexes and self._compiled_regexes[nb].search(registered_domain))
                    or nb.lower().lstrip("*.") == registered_domain
                    or nb.lower().lstrip("*.").endswith("." + registered_domain)
                    for nb in self.never_block_domains
                )
            if not conflicts_nb:
                return apex_wildcard, False, ""

        overbroad, reason = self.is_overbroad_wildcard(rule, aggression=aggression)
        if overbroad:
            return q_dom, True, reason

        return rule, False, ""
