"""Shared, startup-warmed domain suffix extraction helpers."""

import tldextract


# Use the bundled Public Suffix List snapshot only. Disable both network refreshes
# and the per-user disk cache: startup must work for service accounts that
# cannot write to ~/.cache (and the parsed extractor remains warm in memory).
_TLD_EXTRACTOR = tldextract.TLDExtract(cache_dir=None, suffix_list_urls=())
_TLD_EXTRACTOR("bastion-startup-check.example.com")


def extract_domain_parts(domain):
    """Return tldextract's parts using the warmed, offline extractor."""
    return _TLD_EXTRACTOR(domain)
