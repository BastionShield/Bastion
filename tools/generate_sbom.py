#!/usr/bin/env python3
"""Generate a CycloneDX SBOM for the exact packages in requirements.lock."""

import argparse
import datetime as dt
import importlib.metadata as metadata
import json
import re
import sys
import uuid
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def normalize(name):
    return re.sub(r"[-_.]+", "-", name).lower()


def read_lock(path):
    packages = []
    for line_no, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        match = re.fullmatch(r"([A-Za-z0-9_.-]+)==([^;\s]+)", line)
        if not match:
            raise ValueError(f"{path}:{line_no}: expected a pinned name==version entry")
        packages.append((normalize(match.group(1)), match.group(1), match.group(2)))
    return packages


def license_names(dist):
    meta = dist.metadata
    expression = (meta.get("License-Expression") or "").strip()
    if expression and expression.lower() not in {"unknown", "none"}:
        return [expression]

    raw = (meta.get("License") or "").strip()
    if raw:
        known = {
            "mit license": "MIT",
            "apache software license": "Apache-2.0",
            "apache license 2.0": "Apache-2.0",
            "apache license, version 2.0": "Apache-2.0",
            "apache 2.0": "Apache-2.0",
            "bsd license": "BSD-3-Clause",
            "bsd-3-clause": "BSD-3-Clause",
            "isc license (iscl)": "ISC",
            "mozilla public license 2.0 (mpl 2.0)": "MPL-2.0",
        }
        return [known.get(raw.lower(), raw)]

    classifiers = meta.get_all("Classifier", [])
    for classifier in classifiers:
        if classifier.startswith("License :: OSI Approved :: "):
            label = classifier.rsplit(" :: ", 1)[-1]
            return [
                "MIT" if "MIT" in label else
                "Apache-2.0" if "Apache" in label else
                "BSD-3-Clause" if "BSD" in label else
                "ISC" if "ISC" in label else
                "MPL-2.0" if "Mozilla Public License 2.0" in label else
                label
            ]
    return []


def build_bom(lock_path):
    installed = {normalize(dist.metadata.get("Name", dist.name)): dist for dist in metadata.distributions()}
    direct = set()
    requirements_path = ROOT / "requirements.txt"
    for line in requirements_path.read_text(encoding="utf-8").splitlines():
        match = re.match(r"\s*([A-Za-z0-9_.-]+)", line)
        if match and not line.lstrip().startswith("#"):
            direct.add(normalize(match.group(1)))

    components = []
    for normalized, display_name, version in read_lock(lock_path):
        dist = installed.get(normalized)
        if dist is None:
            raise RuntimeError(f"{display_name} is pinned in {lock_path} but is not installed in this environment")
        installed_version = dist.version
        if installed_version != version:
            raise RuntimeError(
                f"{display_name} lock version is {version}, installed version is {installed_version}"
            )
        component = {
            "type": "library",
            "name": dist.metadata.get("Name", display_name),
            "version": version,
            "purl": f"pkg:pypi/{normalized}@{version}",
            "bom-ref": f"pkg:pypi/{normalized}@{version}",
            "scope": "required",
            "properties": [{"name": "bastion:direct-dependency", "value": str(normalized in direct).lower()}],
        }
        licenses = license_names(dist)
        if licenses:
            component["licenses"] = [
                {"expression": license_id}
                if " OR " in license_id or " AND " in license_id
                else {"license": {"name": license_id}}
                if license_id.upper() == "BSD"
                else {"license": {"id": license_id}}
                for license_id in licenses
            ]
        else:
            component["properties"].append({"name": "bastion:license-review", "value": "metadata missing; verify upstream license"})
        project_urls = dist.metadata.get_all("Project-URL", [])
        if project_urls:
            component["externalReferences"] = [
                {"type": "website", "url": entry.split(",", 1)[-1].strip()}
                for entry in project_urls if "," in entry
            ][:5]
        components.append(component)

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
            "component": {
                "type": "application",
                "name": "Bastion",
                "version": "working-tree",
                "bom-ref": "pkg:generic/bastion@working-tree",
                "properties": [
                    {"name": "bastion:python-requires", "value": ">=3.11,<3.14"},
                    {"name": "bastion:platforms", "value": "Linux (primary), macOS (development)"},
                ],
            },
        },
        "components": components,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lock", type=Path, default=ROOT / "requirements.lock")
    parser.add_argument("--output", type=Path, help="Write the SBOM JSON here; stdout if omitted")
    args = parser.parse_args()
    try:
        document = json.dumps(build_bom(args.lock), indent=2, sort_keys=True) + "\n"
    except (OSError, ValueError, RuntimeError) as exc:
        print(f"SBOM generation failed: {exc}", file=sys.stderr)
        return 1
    if args.output:
        args.output.write_text(document, encoding="utf-8")
    else:
        sys.stdout.write(document)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
