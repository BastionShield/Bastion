"""Low-impact notifier for published Bastion GitHub releases.

The checker never installs software. It contacts GitHub only from a background
thread and sends no DNS, client, or policy data. Private repositories require a
server-side read-only token in BASTION_UPDATE_TOKEN.
"""
import json
import logging
import os
import re
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

from core.outbound_safety import safe_urlopen

logger = logging.getLogger("BastionUpdates")
BASE_DIR = Path(__file__).resolve().parent.parent
_DEFAULT_REPOSITORY = "BastionShield/Bastion"
_VERSION_RE = re.compile(
    r"^v?(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$"
)
_REPOSITORY_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
_CHECK_INTERVAL_SEC = 24 * 60 * 60
_FORCE_INTERVAL_SEC = 60


def get_current_version():
    override = str(os.environ.get("BASTION_VERSION") or "").strip()
    if override:
        return override.lstrip("v")
    try:
        return (BASE_DIR / "VERSION").read_text(encoding="utf-8").strip().lstrip("v") or "0.0.0-dev"
    except OSError:
        return "0.0.0-dev"


def _version_key(value):
    match = _VERSION_RE.fullmatch(str(value or "").strip())
    if not match:
        return None
    major, minor, patch, prerelease = match.groups()
    if not prerelease:
        return (int(major), int(minor), int(patch), 1, ())

    identifiers = prerelease.split(".")
    if any(not identifier for identifier in identifiers):
        return None
    # SemVer numeric prerelease identifiers compare numerically and rank below
    # non-numeric identifiers. Reject leading zeroes on numeric identifiers.
    prerelease_key = []
    for identifier in identifiers:
        if identifier.isdigit():
            if len(identifier) > 1 and identifier.startswith("0"):
                return None
            prerelease_key.append((0, int(identifier)))
        else:
            prerelease_key.append((1, identifier))
    return (int(major), int(minor), int(patch), 0, tuple(prerelease_key))


def _empty_state(status, current):
    return {
        "status": status,
        "current_version": current,
        "latest_version": "",
        "release_url": "",
        "checked_at": None,
    }


class ReleaseUpdateChecker:
    def __init__(self):
        self._lock = threading.Lock()
        self._last_attempt = 0.0
        self._state = _empty_state("idle", get_current_version())

    def status(self, *, force=False, disabled=False):
        current = get_current_version()
        if disabled:
            return _empty_state("disabled", current)

        repository = str(os.environ.get("BASTION_UPDATE_REPOSITORY") or _DEFAULT_REPOSITORY).strip()
        token = str(os.environ.get("BASTION_UPDATE_TOKEN") or "").strip()
        if not _REPOSITORY_RE.fullmatch(repository):
            return _empty_state("configuration_error", current)

        now = time.time()
        with self._lock:
            due_after = _FORCE_INTERVAL_SEC if force else _CHECK_INTERVAL_SEC
            if self._state["status"] != "checking" and now - self._last_attempt >= due_after:
                self._last_attempt = now
                self._state = _empty_state("checking", current)
                threading.Thread(
                    target=self._check_release,
                    args=(repository, current, token),
                    name="BastionUpdateCheck",
                    daemon=True,
                ).start()
            return dict(self._state)

    def _check_release(self, repository, current, token):
        state = _empty_state("error", current)
        state["checked_at"] = time.time()
        try:
            headers = {
                "Accept": "application/vnd.github+json",
                "User-Agent": "Bastion-Update-Notifier/1.0",
                "X-GitHub-Api-Version": "2022-11-28",
            }
            if token:
                headers["Authorization"] = f"Bearer {token}"
            request = urllib.request.Request(
                f"https://api.github.com/repos/{repository}/releases?per_page=100",
                headers=headers,
            )
            try:
                with safe_urlopen(request, timeout=5, allow_private=False) as response:
                    payload = json.loads(response.read(2 * 1024 * 1024).decode("utf-8"))
            except urllib.error.HTTPError as exc:
                if exc.code in (401, 403):
                    state["status"] = "auth_error"
                elif exc.code == 404:
                    state["status"] = "auth_required" if not token else "release_not_found"
                else:
                    state["status"] = "error"
                logger.info("GitHub release check returned HTTP %s", exc.code)
                with self._lock:
                    self._state = state
                return

            if not isinstance(payload, list):
                raise ValueError("GitHub releases response must be a list.")
            releases = []
            for release in payload:
                if not isinstance(release, dict) or release.get("draft"):
                    continue
                tag = str(release.get("tag_name") or "").strip().lstrip("v")
                version_key = _version_key(tag)
                if not version_key:
                    continue
                release_url = str(release.get("html_url") or "").strip()
                if not release_url.startswith(f"https://github.com/{repository}/releases/"):
                    release_url = ""
                releases.append((version_key, tag, release_url))

            if not releases:
                state["status"] = "release_not_found"
                with self._lock:
                    self._state = state
                return

            latest_key, latest, release_url = max(releases, key=lambda item: item[0])
            current_key = _version_key(current)
            if not latest_key or not current_key:
                raise ValueError("Release tags and installed version must use semantic versioning.")
            state.update({
                "status": "update_available" if latest_key > current_key else "up_to_date",
                "latest_version": latest,
                "release_url": release_url,
            })
        except Exception as exc:
            logger.info("Release update check did not complete: %s", type(exc).__name__)
        with self._lock:
            self._state = state


_checker = ReleaseUpdateChecker()


def get_update_status(*, force=False, disabled=False):
    return _checker.status(force=force, disabled=disabled)
