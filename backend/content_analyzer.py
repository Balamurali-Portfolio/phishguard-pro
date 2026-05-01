"""
Content Analyzer — DistilBERT Phishing Detection + Lexical Feature Extraction
Uses cybersectony/phishing-email-detection-distilbert_v2.4.1 for state-of-the-art
phishing text classification with uncertainty detection for Active Learning.
"""

import re
import math
from dataclasses import dataclass
from typing import Dict, List, Optional
from html.parser import HTMLParser
from io import StringIO


# --- Keyword Dictionaries ---

URGENCY_KEYWORDS = [
    "urgent", "immediately", "right away", "asap", "time sensitive",
    "expire", "expiring", "deadline", "limited time", "act now",
    "don't delay", "hurry", "last chance", "final notice", "within 24 hours",
    "within 48 hours", "hours remaining", "suspend", "suspended", "suspension",
    "terminate", "terminated", "closure", "deactivat", "restricted",
]

FEAR_KEYWORDS = [
    "breach", "unauthorized", "compromise", "hack", "stolen",
    "illegal", "fraud", "suspicious activity", "unusual activity",
    "security alert", "warning", "threat", "violation", "penalty",
    "lawsuit", "legal action", "arrest", "criminal", "investigate",
]

ACTION_KEYWORDS = [
    "click here", "click below", "click the link", "verify your",
    "confirm your", "update your", "validate your", "restore your",
    "unlock your", "recover your", "login now", "sign in now",
    "enter your password", "enter your credentials", "provide your",
    "reply with", "send your", "submit your", "download attachment",
    "open attachment", "enable macros",
]

REWARD_KEYWORDS = [
    "congratulations", "you've won", "winner", "prize", "reward",
    "gift card", "free", "bonus", "lottery", "inheritance",
    "million dollars", "selected", "lucky", "claim your",
]


class HTMLTextExtractor(HTMLParser):
    """Strip HTML tags to extract plain text."""

    def __init__(self):
        super().__init__()
        self.result = []
        self._skip = False

    def handle_starttag(self, tag, attrs):
        if tag in ('script', 'style'):
            self._skip = True

    def handle_endtag(self, tag):
        if tag in ('script', 'style'):
            self._skip = False

    def handle_data(self, data):
        if not self._skip:
            self.result.append(data)

    def get_text(self):
        return ' '.join(self.result)


@dataclass
class ContentFeatures:
    """Feature vector from email content analysis."""
    transformer_phishing_score: float = 0.0   # 0.0 - 1.0 from BERT model
    urgency_count: float = 0.0                # Count of urgency keywords
    fear_count: float = 0.0                   # Count of fear keywords
    action_count: float = 0.0                 # Count of action-demand keywords
    reward_count: float = 0.0                 # Count of reward/bait keywords
    text_entropy: float = 0.0                 # Shannon entropy of text (gibberish detection)
    exclamation_ratio: float = 0.0            # Ratio of exclamation marks to total chars
    is_uncertain: bool = False                # True if confidence is in the 40-70% zone

    def to_dict(self) -> Dict[str, float]:
        return {
            "transformer_phishing_score": self.transformer_phishing_score,
            "urgency_count": self.urgency_count,
            "fear_count": self.fear_count,
            "action_count": self.action_count,
            "reward_count": self.reward_count,
            "text_entropy": self.text_entropy,
            "exclamation_ratio": self.exclamation_ratio,
        }

    def to_vector(self) -> List[float]:
        return list(self.to_dict().values())


def clean_email_text(raw_text: str) -> str:
    """Strip HTML tags, URLs, and excessive whitespace from email text."""
    # Remove HTML tags
    try:
        extractor = HTMLTextExtractor()
        extractor.feed(raw_text)
        text = extractor.get_text()
    except Exception:
        text = re.sub(r'<[^>]+>', ' ', raw_text)

    # Remove URLs (we handle these separately in url_analyzer)
    text = re.sub(r'https?://\S+', '', text)
    # Remove email addresses
    text = re.sub(r'\S+@\S+\.\S+', '', text)
    # Normalize whitespace
    text = re.sub(r'\s+', ' ', text).strip()
    return text


def _count_keywords(text: str, keywords: List[str]) -> int:
    """Count occurrences of keywords in text (case-insensitive)."""
    text_lower = text.lower()
    count = 0
    for kw in keywords:
        count += len(re.findall(re.escape(kw), text_lower))
    return count


def _calculate_entropy(text: str) -> float:
    """Calculate Shannon entropy of text characters."""
    if not text:
        return 0.0
    freq = {}
    for char in text.lower():
        freq[char] = freq.get(char, 0) + 1
    length = len(text)
    entropy = 0.0
    for count in freq.values():
        p = count / length
        if p > 0:
            entropy -= p * math.log2(p)
    return round(entropy, 4)


# Uncertainty thresholds for Active Learning
UNCERTAINTY_LOW = 0.40
UNCERTAINTY_HIGH = 0.70


class ContentAnalyzer:
    """
    Analyzes email content using DistilBERT and lexical features.
    
    Uses cybersectony/phishing-email-detection-distilbert_v2.4.1 — a DistilBERT
    model fine-tuned specifically for phishing email detection with 4-class output
    (legitimate_email, phishing_email, legitimate_url, phishing_url).
    
    Includes uncertainty detection: emails with confidence between 40-70% are
    flagged for human review (Active Learning).
    """

    def __init__(self):
        self.classifier = None
        self._loaded = False

    def load_model(self):
        """Load the DistilBERT phishing detection pipeline."""
        if self._loaded:
            return

        try:
            from transformers import pipeline

            print("[ContentAnalyzer] Loading DistilBERT phishing detection model...")
            self.classifier = pipeline(
                "text-classification",
                model="cybersectony/phishing-email-detection-distilbert_v2.4.1",
                top_k=None,  # Return all class probabilities
            )
            self._loaded = True
            print("[ContentAnalyzer] DistilBERT model loaded successfully.")
        except Exception as e:
            print(f"[ContentAnalyzer] WARNING: Could not load DistilBERT model: {e}")
            print("[ContentAnalyzer] Will use lexical features only as fallback.")
            self._loaded = True  # Mark as loaded to avoid retry loops

    def analyze(self, subject: str, body: str) -> ContentFeatures:
        """
        Analyze email content and return feature vector.
        Includes uncertainty detection for Active Learning.
        """
        features = ContentFeatures()

        # Clean the text
        clean_body = clean_email_text(body)
        full_text = f"{subject} {clean_body}".strip()

        if not full_text:
            return features

        # --- DistilBERT Classification ---
        if self.classifier is not None:
            try:
                # Truncate to model's max length (~512 tokens ≈ 2000 chars)
                truncated = full_text[:2000]
                results = self.classifier(truncated)

                if results and isinstance(results, list):
                    scores = results[0] if isinstance(results[0], list) else results

                    # Extract phishing email probability
                    phishing_score = 0.0
                    for entry in scores:
                        label = entry.get('label', '').lower()
                        score = entry.get('score', 0.0)
                        if 'phishing' in label and 'email' in label:
                            phishing_score = score
                            break
                        elif label == 'phishing_email' or label == 'LABEL_1':
                            phishing_score = score
                            break

                    # If no specific phishing_email label found, check for any phishing label
                    if phishing_score == 0.0:
                        for entry in scores:
                            label = entry.get('label', '').lower()
                            score = entry.get('score', 0.0)
                            if 'phishing' in label:
                                phishing_score = max(phishing_score, score)

                    features.transformer_phishing_score = round(phishing_score, 4)

                    # --- Uncertainty Detection (Active Learning Core) ---
                    # If confidence falls in the "uncertain zone" (40-70%), 
                    # flag for human review
                    if UNCERTAINTY_LOW <= phishing_score <= UNCERTAINTY_HIGH:
                        features.is_uncertain = True
                    # Also flag if the model is uncertain the OTHER way
                    elif (1.0 - phishing_score) >= UNCERTAINTY_LOW and (1.0 - phishing_score) <= UNCERTAINTY_HIGH:
                        features.is_uncertain = True

            except Exception as e:
                import traceback
                print(f"[ContentAnalyzer] DistilBERT inference failed: {e}")
                traceback.print_exc()

        # --- Lexical Features (Always computed — Auxiliary signals) ---
        features.urgency_count = float(_count_keywords(full_text, URGENCY_KEYWORDS))
        features.fear_count = float(_count_keywords(full_text, FEAR_KEYWORDS))
        features.action_count = float(_count_keywords(full_text, ACTION_KEYWORDS))
        features.reward_count = float(_count_keywords(full_text, REWARD_KEYWORDS))

        # --- Text Statistics ---
        features.text_entropy = _calculate_entropy(full_text)
        exclamation_count = full_text.count('!')
        features.exclamation_ratio = round(exclamation_count / max(len(full_text), 1), 6)

        return features
