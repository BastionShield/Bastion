"""Low-impact, opt-in check for published Bastion releases.

The checker never installs software. It contacts GitHub only when
BASTION_UPDATE_REPOSITORY is configured, and only from a background thread.
"""
import json
import logging
import os
import re
import threading
import time
import urllib.request
from pathlib import Path

from core.outbound_safety import safe_urlopen

logger = logging.getLogger("BastionUpdates")
BASE_DIR = Path(__file__).resolve().parent.parent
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
    return (int(major), int(minor), int(patch), 0 if prerelease else 1)


class ReleaseUpdateChecker:
    def __init__(self):
        self._lock = threading.Lock()
        self._last_attempt = 0.0
        self._state = {
            "status": "idle",
            "current_version": get_current_version(),
            "latest_version": "",
            "release_url": "",
            "checked_at": None,
        }

    def status(self, *, force=False, disabled=False):
        current = get_current_version()
        if disabled:
            return {
                "status": "disabled",
                "current_version": current,
                "latest_version": "",
                "release_url": "",
                "checked_at": None,
            }

        repository = str(os.environ.get("BASTION_UPDATE_REPOSITORY") or "").strip()
        if not repository:
            return {
                "status": "unconfigured",
                "current_version": current,
                "latest_version": "",
                "release_url": "",
                "checked_at": None,
            }
        if not _REPOSITORY_RE.fullmatch(repository):
            return {
                "status": "configuration_error",
                "current_version": current,
                "latest_version": "",
                "release_url": "",
                "checked_at": None,
            }

        now = time.time()
        with self._lock:
            due_after = _FORCE_INTERVAL_SEC if force else _CHECK_INTERVAL_SEC
            if self._state["status"] != "checking" and now - self._last_attempt >= due_after:
                self._last_attempt = now
                self._state = {
                    "status": "checking",
                    "current_version": current,
                    "latest_version": "",
                    "release_url": "",
                    "checked_at": None,
                }
                threading.Thread(
                    target=self._check_release,
                    args=(repository, current),
                    name="BastionUpdateCheck",
                    daemon=True,
                ).start()
            return dict(self._state)

    def _check_release(self, repository, current):
        state = {
            "status": "error",
            "current_version": current,
            "latest_version": "",
            "release_url": "",
            "checked_at": time.time(),
        }
        try:
            request = urllib.request.Request(
                f"https://api.github.com/repos/{repository}/releases/latest",
                headers={
                    "Accept": "application/vnd.github+json",
                    "User-Agent": "Bastion-Update-Notifier/1.0",
                },
            )
            with safe_urlopen(request, timeout=5, allow_private=False) as response:
                payload = json.loads(response.read(128 * 1024).decode("utf-8"))
            latest = str(payload.get("tag_name") or "").strip().lstrip("v")
            latest_key = _version_key(latest)
            current_key = _version_key(current)
            release_url = str(payload.get("html_url") or "").strip()
            if not latest_key or not current_key:
                raise ValueError("Release tag must use semantic versioning.")
            if not release_url.startswith(f"https://github.com/{repository}/releases/"):
                release_url = ""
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
