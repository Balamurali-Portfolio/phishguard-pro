"""
URL Analyzer — Static URL Feature Engineering
Extracts lexical and structural features from URLs without visiting them.
"""

import re
import math
from dataclasses import dataclass
from typing import Dict, List, Optional
from urllib.parse import urlparse

try:
    import Levenshtein
    HAS_LEVENSHTEIN = True
except ImportError:
    HAS_LEVENSHTEIN = False


# Top brand domains for typosquatting detection
BRAND_DOMAINS = [
    "google.com", "facebook.com", "apple.com", "amazon.com", "microsoft.com",
    "paypal.com", "netflix.com", "instagram.com", "twitter.com", "linkedin.com",
    "dropbox.com", "github.com", "yahoo.com", "outlook.com", "chase.com",
    "wellsfargo.com", "bankofamerica.com", "citibank.com", "usbank.com",
    "americanexpress.com", "discover.com", "capitalone.com", "hsbc.com",
    "ups.com", "fedex.com", "dhl.com", "usps.com", "irs.gov",
    "adobe.com", "zoom.us", "slack.com", "salesforce.com", "stripe.com",
    "ebay.com", "walmart.com", "bestbuy.com", "target.com", "costco.com",
    "coinbase.com", "binance.com", "blockchain.com", "whatsapp.com",
    "telegram.org", "signal.org", "reddit.com", "twitch.tv", "spotify.com",
    "icloud.com", "office.com", "live.com", "hotmail.com", "steam.com",
]

SUSPICIOUS_TLDS = {
    ".xyz", ".top", ".win", ".click", ".link", ".loan", ".gq", ".ml",
    ".cf", ".ga", ".tk", ".buzz", ".icu", ".quest", ".rest", ".surf",
    ".cam", ".monster", ".beauty", ".hair", ".sbs", ".cfd",
}

URL_REGEX = re.compile(
    r'https?://[^\s<>"\')\]]+|'
    r'www\.[^\s<>"\')\]]+',
    re.IGNORECASE
)


@dataclass
class URLFeatures:
    """Feature vector from URL analysis (aggregated across all URLs in email)."""
    num_urls: float = 0.0                # Total number of URLs found
    avg_url_length: float = 0.0          # Average URL length
    max_url_length: float = 0.0          # Maximum URL length
    total_dots: float = 0.0              # Total dots across all domains
    total_hyphens: float = 0.0           # Total hyphens across all domains
    has_ip_address: float = 0.0          # 1.0 if any URL uses an IP address
    has_at_symbol: float = 0.0           # 1.0 if any URL contains @
    avg_entropy: float = 0.0             # Average domain entropy
    non_https_count: float = 0.0         # Number of non-HTTPS URLs
    avg_path_depth: float = 0.0          # Average path depth (/ count)
    has_port: float = 0.0                # 1.0 if any URL specifies a non-standard port
    suspicious_tld_count: float = 0.0    # Count of URLs with suspicious TLDs
    typosquatting_score: float = 0.0     # Max typosquatting similarity score
    has_encoded_chars: float = 0.0       # 1.0 if URL contains % encoded characters
    subdomain_count: float = 0.0         # Average number of subdomains

    def to_dict(self) -> Dict[str, float]:
        return {
            "num_urls": self.num_urls,
            "avg_url_length": self.avg_url_length,
            "max_url_length": self.max_url_length,
            "total_dots": self.total_dots,
            "total_hyphens": self.total_hyphens,
            "has_ip_address": self.has_ip_address,
            "has_at_symbol": self.has_at_symbol,
            "avg_entropy": self.avg_entropy,
            "non_https_count": self.non_https_count,
            "avg_path_depth": self.avg_path_depth,
            "has_port": self.has_port,
            "suspicious_tld_count": self.suspicious_tld_count,
            "typosquatting_score": self.typosquatting_score,
            "has_encoded_chars": self.has_encoded_chars,
            "subdomain_count": self.subdomain_count,
        }

    def to_vector(self) -> List[float]:
        return list(self.to_dict().values())


def extract_urls(text: str) -> List[str]:
    """Extract all URLs from text using regex."""
    urls = URL_REGEX.findall(text)
    # Normalize — ensure scheme
    normalized = []
    for url in urls:
        url = url.rstrip('.,;:!?)')
        if not url.startswith('http'):
            url = 'http://' + url
        normalized.append(url)
    return normalized


def _domain_entropy(domain: str) -> float:
    """Calculate Shannon entropy of a domain string."""
    if not domain:
        return 0.0
    freq = {}
    for char in domain.lower():
        freq[char] = freq.get(char, 0) + 1
    length = len(domain)
    entropy = 0.0
    for count in freq.values():
        p = count / length
        if p > 0:
            entropy -= p * math.log2(p)
    return round(entropy, 4)


def _check_typosquatting(domain: str) -> float:
    """
    Check if domain is a typosquat of a known brand.
    Returns similarity score (0.0 - 1.0), where higher = more suspicious.
    """
    if not HAS_LEVENSHTEIN:
        # Fallback: simple substring check
        for brand in BRAND_DOMAINS:
            brand_name = brand.split('.')[0]
            if brand_name in domain and domain != brand:
                return 0.8
        return 0.0

    # Extract the second-level domain
    parts = domain.split('.')
    if len(parts) >= 2:
        sld = parts[-2]  # second-level domain
    else:
        sld = domain

    max_score = 0.0
    for brand in BRAND_DOMAINS:
        brand_name = brand.split('.')[0]
        if brand_name == sld:
            continue  # Exact match = not a typosquat

        distance = Levenshtein.distance(sld, brand_name)
        max_len = max(len(sld), len(brand_name))
        if max_len == 0:
            continue

        similarity = 1.0 - (distance / max_len)
        # Only flag if very similar but not exact (1-2 char difference)
        if similarity >= 0.75 and distance <= 3:
            max_score = max(max_score, similarity)

    return round(max_score, 4)


def _is_ip_address(hostname: str) -> bool:
    """Check if hostname is an IP address."""
    # IPv4
    ipv4_pattern = re.compile(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$')
    if ipv4_pattern.match(hostname):
        return True
    # IPv6 (simplified check)
    if ':' in hostname and any(c in '0123456789abcdef:' for c in hostname.lower()):
        return True
    return False


def analyze_urls(text: str) -> URLFeatures:
    """
    Extract and analyze all URLs from email text.

    Args:
        text: Raw email body (may contain HTML)

    Returns:
        URLFeatures dataclass with 15 aggregated features
    """
    features = URLFeatures()
    urls = extract_urls(text)

    if not urls:
        return features

    features.num_urls = float(len(urls))

    url_lengths = []
    entropies = []
    path_depths = []
    subdomain_counts = []
    max_typo_score = 0.0

    for url in urls:
        try:
            parsed = urlparse(url)
        except Exception:
            continue

        hostname = parsed.hostname or ""
        path = parsed.path or ""

        # URL length
        url_lengths.append(len(url))

        # Dots and hyphens in hostname
        features.total_dots += hostname.count('.')
        features.total_hyphens += hostname.count('-')

        # IP address check
        if _is_ip_address(hostname):
            features.has_ip_address = 1.0

        # @ symbol
        if '@' in url:
            features.has_at_symbol = 1.0

        # Domain entropy
        entropies.append(_domain_entropy(hostname))

        # HTTPS check
        if parsed.scheme != 'https':
            features.non_https_count += 1.0

        # Path depth
        depth = len([p for p in path.split('/') if p])
        path_depths.append(depth)

        # Port check
        try:
            if parsed.port and parsed.port not in (80, 443):
                features.has_port = 1.0
        except ValueError:
            # Malformed port string in parsed URL (e.g., due to trailing characters in regex capture)
            features.has_port = 1.0

        # Suspicious TLD
        for tld in SUSPICIOUS_TLDS:
            if hostname.endswith(tld):
                features.suspicious_tld_count += 1.0
                break

        # Typosquatting
        typo_score = _check_typosquatting(hostname)
        max_typo_score = max(max_typo_score, typo_score)

        # Encoded characters
        if '%' in url:
            features.has_encoded_chars = 1.0

        # Subdomain count
        parts = hostname.split('.')
        subdomain_counts.append(max(0, len(parts) - 2))

    # Aggregations
    features.avg_url_length = round(sum(url_lengths) / len(url_lengths), 2) if url_lengths else 0.0
    features.max_url_length = float(max(url_lengths)) if url_lengths else 0.0
    features.avg_entropy = round(sum(entropies) / len(entropies), 4) if entropies else 0.0
    features.avg_path_depth = round(sum(path_depths) / len(path_depths), 2) if path_depths else 0.0
    features.typosquatting_score = max_typo_score
    features.subdomain_count = round(sum(subdomain_counts) / len(subdomain_counts), 2) if subdomain_counts else 0.0

    return features


def get_url_list(text: str) -> List[Dict[str, str]]:
    """
    Get a clean list of URLs with their parsed components for display.
    """
    urls = extract_urls(text)
    result = []
    for url in urls:
        try:
            parsed = urlparse(url)
            result.append({
                "url": url,
                "domain": parsed.hostname or "unknown",
                "scheme": parsed.scheme or "http",
                "path": parsed.path or "/",
            })
        except Exception:
            result.append({"url": url, "domain": "unknown", "scheme": "http", "path": "/"})
    return result
