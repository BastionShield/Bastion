# Packaging and dependency audit

## Supported runtime

- Python: CPython `>=3.11,<3.14`. `dnspython` 2.9.2, required to include the DNS parsing security fixes, dropped Python 3.10 support. The code itself uses Python 3.10 syntax, but supported installs now require Python 3.11 or newer. The lock must be installed and audited with Python 3.11+.
- Operating system: Linux is the primary appliance target (including Raspberry Pi OS). macOS is supported for development and has been used to run the test suite. Windows is not a supported deployment target.
- Bastion needs permission to bind DNS port 53 and needs access to the network interfaces and routing information used by its discovery and upstream features.

## Install from the pinned environment

The root `requirements.lock` pins the Python dependency set. The broad manifests also set minimum secure versions for `dnspython` and `filelock`, so an unlocked install does not select the versions flagged by the November 2026 audit.

```sh
python3.11 -m venv .venv311  # or use python3 if it is Python 3.11 or newer
. .venv311/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.lock
python -m unittest discover -s tests -v
```

The broad lower-bound manifest remains at `requirements.txt` for dependency updates. Regenerate and review the lock file whenever that manifest changes. The Gemini SDK is present in the lock, but its features remain dormant until an administrator explicitly enables Experimental AI with a saved API key.

## SBOM

`sbom.cdx.json` is a CycloneDX 1.5 inventory for the versions in `requirements.lock`, with package license metadata. Generate or regenerate it from an environment installed from that lock; the generator fails if a locked package is missing or installed at a different version.

```sh
.venv311/bin/python tools/generate_sbom.py --output sbom.cdx.json
```

Frontend code is served from Bastion’s local `static/` trees. The dashboard does not load JavaScript libraries from third-party CDNs; font icons, charts, and UI behavior are implemented in local assets. Review newly added assets for provenance and license before including them in a release.

The dashboard also requests Google-hosted favicons for domains shown in dashboard and policy views (`www.google.com/s2/favicons?domain=...`). This sends the displayed domain name to Google and depends on an external service. It is an external data flow, even though it is not a JavaScript or CSS dependency; disclose it in privacy documentation and review whether it should remain enabled for a public release.

See [DNS_SECURITY.md](DNS_SECURITY.md) for the listener boundary, DNS bypass limits, upstream/DNSSEC behavior, Kill-Switch scope, and external data flows.

## License and vulnerability checks

The SBOM records upstream package license metadata where provided. A blank license field is a review item, not an assertion that the package is permissively licensed. Confirm license notices against the upstream project before release.

Run a current vulnerability audit from a network-enabled Python 3.11+ development environment with `pip-audit` installed:

```sh
pip-audit -r requirements.lock
```

The initial November 23, 2026 audit reported 19 advisories across `dnspython==2.8.0` and `filelock==4.1.0`. The locks and minimum-version manifests now specify `dnspython>=2.9.2` and `filelock>=4.2.1`. A follow-up `pip-audit 2.10.1` run under CPython 3.11.17 against the updated root lock reported **no known vulnerabilities**. Repeat the scan whenever dependencies or the lock change and before each public release.
