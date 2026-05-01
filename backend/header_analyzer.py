"""
Header Analyzer — SPF/DKIM/DMARC + Sender Reputation
Extracts authentication signals and anomaly features from email headers.
"""

import re
from dataclasses import dataclass, field
from typing import List, Dict, Optional


# Common free email providers (used for reputation heuristic)
FREE_EMAIL_PROVIDERS = {
    "gmail.com", "yahoo.com", "hotmail.com", "outlook.com", "aol.com",
    "icloud.com", "mail.com", "protonmail.com", "zoho.com", "yandex.com",
    "gmx.com", "live.com", "msn.com", "qq.com", "163.com", "126.com",
    "rediffmail.com", "tutanota.com", "fastmail.com", "hushmail.com"
}

# Suspicious sender patterns
SUSPICIOUS_SENDER_PATTERNS = [
    r"no[-_]?reply@",
    r"security[-_]?alert@",
    r"account[-_]?update@",
    r"support@.*(?!google|microsoft|apple|amazon)",
    r"admin@",
    r"service@",
    r"notification@",
    r"verify@",
    r"helpdesk@",
]


@dataclass
class HeaderFeatures:
    """Feature vector extracted from email headers."""
    spf_pass: float = 0.0        # 1.0 = pass, 0.5 = softfail/neutral, 0.0 = fail/none
    dkim_pass: float = 0.0       # 1.0 = pass, 0.0 = fail/none
    dmarc_pass: float = 0.0      # 1.0 = pass, 0.0 = fail/none
    is_free_provider: float = 0.0  # 1.0 if sender uses free email
    display_name_mismatch: float = 0.0  # 1.0 if display name domain ≠ actual domain
    has_reply_to_mismatch: float = 0.0  # 1.0 if Reply-To ≠ From
    suspicious_sender_pattern: float = 0.0  # 1.0 if matches known phishing sender patterns
    auth_score: float = 0.0      # Combined authentication score (0.0 - 1.0)

    def to_dict(self) -> Dict[str, float]:
        return {
            "spf_pass": self.spf_pass,
            "dkim_pass": self.dkim_pass,
            "dmarc_pass": self.dmarc_pass,
            "is_free_provider": self.is_free_provider,
            "display_name_mismatch": self.display_name_mismatch,
            "has_reply_to_mismatch": self.has_reply_to_mismatch,
            "suspicious_sender_pattern": self.suspicious_sender_pattern,
            "auth_score": self.auth_score,
        }

    def to_vector(self) -> List[float]:
        return list(self.to_dict().values())


def _parse_auth_result(auth_results: str, mechanism: str) -> float:
    """Parse Authentication-Results header for a specific mechanism."""
    if not auth_results:
        return 0.0

    pattern = rf"{mechanism}\s*=\s*(\w+)"
    match = re.search(pattern, auth_results, re.IGNORECASE)
    if not match:
        return 0.0

    result = match.group(1).lower()
    if result == "pass":
        return 1.0
    elif result in ("softfail", "neutral", "temperror"):
        return 0.5
    else:  # fail, none, permerror
        return 0.0


def _extract_email_address(from_header: str) -> Optional[str]:
    """Extract the raw email address from a From header."""
    match = re.search(r'<([^>]+)>', from_header)
    if match:
        return match.group(1).lower()
    # Might just be a plain email
    match = re.search(r'[\w.+-]+@[\w-]+\.[\w.]+', from_header)
    if match:
        return match.group(0).lower()
    return None


def _extract_display_name(from_header: str) -> Optional[str]:
    """Extract the display name from a From header."""
    match = re.match(r'^"?([^"<]+)"?\s*<', from_header)
    if match:
        return match.group(1).strip()
    return None


def _extract_domain(email: str) -> Optional[str]:
    """Extract domain from email address."""
    if "@" in email:
        return email.split("@")[1].lower()
    return None


def analyze_headers(headers: Dict[str, str]) -> HeaderFeatures:
    """
    Analyze email headers and return a feature vector.
    
    Args:
        headers: Dict of header name -> value. Expected keys:
            - 'From': Sender address
            - 'Reply-To': Reply-to address (optional)
            - 'Authentication-Results': Auth result header (optional)
            - 'Received-SPF': SPF result header (optional)
            - 'DKIM-Signature': DKIM signature (optional)
    
    Returns:
        HeaderFeatures dataclass with 8 numeric features.
    """
    features = HeaderFeatures()

    # --- SPF Analysis ---
    auth_results = headers.get("Authentication-Results", "")
    received_spf = headers.get("Received-SPF", "")

    if auth_results:
        features.spf_pass = _parse_auth_result(auth_results, "spf")
    elif received_spf:
        spf_lower = received_spf.lower()
        if "pass" in spf_lower:
            features.spf_pass = 1.0
        elif "softfail" in spf_lower or "neutral" in spf_lower:
            features.spf_pass = 0.5

    # --- DKIM Analysis ---
    if auth_results:
        features.dkim_pass = _parse_auth_result(auth_results, "dkim")
    elif headers.get("DKIM-Signature"):
        # Has a signature but we can't verify — give partial credit
        features.dkim_pass = 0.5

    # --- DMARC Analysis ---
    if auth_results:
        features.dmarc_pass = _parse_auth_result(auth_results, "dmarc")

    # --- Sender Reputation ---
    from_header = headers.get("From", "")
    sender_email = _extract_email_address(from_header)
    display_name = _extract_display_name(from_header)

    if sender_email:
        sender_domain = _extract_domain(sender_email)
        if sender_domain and sender_domain in FREE_EMAIL_PROVIDERS:
            features.is_free_provider = 1.0

        # Check display name mismatch (e.g., "PayPal Support <hacker@evil.com>")
        if display_name and sender_domain:
            # Check if display name contains a domain that doesn't match sender
            domain_in_name = re.search(r'[\w-]+\.(com|org|net|io|co)', display_name.lower())
            if domain_in_name:
                name_domain = domain_in_name.group(0)
                if name_domain != sender_domain and name_domain not in sender_domain:
                    features.display_name_mismatch = 1.0

        # Check suspicious sender patterns
        for pattern in SUSPICIOUS_SENDER_PATTERNS:
            if re.search(pattern, sender_email, re.IGNORECASE):
                features.suspicious_sender_pattern = 1.0
                break

    # --- Reply-To Mismatch ---
    reply_to = headers.get("Reply-To", "")
    if reply_to and sender_email:
        reply_email = _extract_email_address(reply_to)
        if reply_email and reply_email != sender_email:
            reply_domain = _extract_domain(reply_email)
            sender_domain = _extract_domain(sender_email)
            if reply_domain and sender_domain and reply_domain != sender_domain:
                features.has_reply_to_mismatch = 1.0

    # --- Combined Auth Score ---
    auth_total = features.spf_pass + features.dkim_pass + features.dmarc_pass
    features.auth_score = round(auth_total / 3.0, 4)

    return features
