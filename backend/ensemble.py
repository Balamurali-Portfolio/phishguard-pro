"""
Ensemble Model — Multi-View Fusion with XGBoost + SHAP Explainability
Combines Header, Content, and URL features into a single verdict.
"""

import os
import json
import numpy as np
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from header_analyzer import HeaderFeatures
from content_analyzer import ContentFeatures
from url_analyzer import URLFeatures
from url_crawler import CrawlFeatures


FEATURE_NAMES = [
    # Header features (8)
    "hdr_spf_pass", "hdr_dkim_pass", "hdr_dmarc_pass", "hdr_is_free_provider",
    "hdr_display_name_mismatch", "hdr_reply_to_mismatch", "hdr_suspicious_sender",
    "hdr_auth_score",
    # Content features (7)
    "cnt_transformer_score", "cnt_urgency_count", "cnt_fear_count",
    "cnt_action_count", "cnt_reward_count", "cnt_text_entropy", "cnt_exclamation_ratio",
    # URL features (15)
    "url_num_urls", "url_avg_length", "url_max_length", "url_total_dots",
    "url_total_hyphens", "url_has_ip", "url_has_at", "url_avg_entropy",
    "url_non_https", "url_avg_path_depth", "url_has_port", "url_suspicious_tld",
    "url_typosquatting", "url_encoded_chars", "url_subdomain_count",
    # Crawl features (10)
    "crawl_num_redirects", "crawl_domain_changed", "crawl_has_password",
    "crawl_has_login_form", "crawl_hidden_iframe", "crawl_right_click_disabled",
    "crawl_form_external", "crawl_is_https", "crawl_load_time", "crawl_content_length",
]


@dataclass
class Explanation:
    """A single SHAP-style feature explanation."""
    feature: str
    value: float       # The feature value
    impact: float      # Positive = pushes towards phishing, negative = towards legit
    label: str         # Human-readable description of what this means

    def to_dict(self):
        return {
            "feature": self.feature,
            "value": self.value,
            "impact": self.impact,
            "label": self.label,
        }


@dataclass
class Verdict:
    """Final analysis verdict."""
    label: str                          # "Phishing" or "Legitimate"
    confidence: float                   # 0.0 - 100.0
    phishing_probability: float         # 0.0 - 1.0
    header_score: float                 # 0.0 - 100.0 (header risk)
    content_score: float                # 0.0 - 100.0 (content risk)
    url_score: float                    # 0.0 - 100.0 (URL risk)
    needs_feedback: bool = False        # True if prediction is uncertain (Active Learning)
    explanations: List[Explanation] = field(default_factory=list)

    def to_dict(self):
        return {
            "label": self.label,
            "confidence": self.confidence,
            "phishing_probability": self.phishing_probability,
            "header_score": self.header_score,
            "content_score": self.content_score,
            "url_score": self.url_score,
            "needs_feedback": self.needs_feedback,
            "explanations": [e.to_dict() for e in self.explanations],
        }


# Human-readable labels for features
FEATURE_LABELS = {
    "hdr_spf_pass": "SPF authentication",
    "hdr_dkim_pass": "DKIM signature",
    "hdr_dmarc_pass": "DMARC policy",
    "hdr_is_free_provider": "Free email provider (Gmail, Yahoo, etc.)",
    "hdr_display_name_mismatch": "Display name doesn't match sender domain",
    "hdr_reply_to_mismatch": "Reply-To address differs from sender",
    "hdr_suspicious_sender": "Sender pattern matches known phishing formats",
    "hdr_auth_score": "Overall email authentication score",
    "cnt_transformer_score": "AI model detected phishing language patterns",
    "cnt_urgency_count": "Urgency keywords (urgent, immediately, etc.)",
    "cnt_fear_count": "Fear-inducing language (breach, unauthorized, etc.)",
    "cnt_action_count": "Action demands (click here, verify your, etc.)",
    "cnt_reward_count": "Reward/bait language (congratulations, you've won, etc.)",
    "cnt_text_entropy": "Text character entropy",
    "cnt_exclamation_ratio": "Excessive exclamation marks",
    "url_num_urls": "Number of URLs in email",
    "url_avg_length": "Average URL length (longer URLs are suspicious)",
    "url_max_length": "Maximum URL length",
    "url_total_dots": "Domain dot count (subdomain abuse)",
    "url_total_hyphens": "Domain hyphen count",
    "url_has_ip": "URL uses IP address instead of domain",
    "url_has_at": "URL contains @ symbol (credential injection)",
    "url_avg_entropy": "Domain randomness (gibberish domain names)",
    "url_non_https": "Non-secure (HTTP) links",
    "url_avg_path_depth": "Deep URL paths",
    "url_has_port": "Non-standard port in URL",
    "url_suspicious_tld": "Suspicious top-level domain (.xyz, .tk, etc.)",
    "url_typosquatting": "Domain similar to known brand (typosquatting)",
    "url_encoded_chars": "URL contains encoded characters",
    "url_subdomain_count": "Number of subdomains",
    "crawl_num_redirects": "URL redirections (hops)",
    "crawl_domain_changed": "Final destination is a different domain",
    "crawl_has_password": "Page has password input field",
    "crawl_has_login_form": "Page appears to be a login form",
    "crawl_hidden_iframe": "Page contains hidden iframes",
    "crawl_right_click_disabled": "Right-click is disabled",
    "crawl_form_external": "Form submits data to external domain",
    "crawl_is_https": "Final page uses HTTPS",
    "crawl_load_time": "Page load time",
    "crawl_content_length": "Page content size",
}


class EnsembleModel:
    """
    Multi-view fusion model.
    Uses XGBoost if trained model exists, otherwise rule-based weighted scoring.
    """

    def __init__(self, model_dir: str = "models"):
        self.model_dir = model_dir
        self.xgb_model = None
        self.shap_explainer = None
        self._load_model()

    def _load_model(self):
        """Try to load a pre-trained XGBoost model."""
        model_path = os.path.join(self.model_dir, "ensemble_xgb.json")
        if os.path.exists(model_path):
            try:
                from xgboost import XGBClassifier
                self.xgb_model = XGBClassifier()
                self.xgb_model.load_model(model_path)
                print("[Ensemble] Loaded XGBoost model from disk.")

                # Try to create SHAP explainer
                try:
                    import shap
                    self.shap_explainer = shap.TreeExplainer(self.xgb_model)
                    print("[Ensemble] SHAP explainer ready.")
                except Exception as e:
                    print(f"[Ensemble] SHAP not available: {e}")
            except Exception as e:
                print(f"[Ensemble] Could not load XGBoost: {e}")
        else:
            print("[Ensemble] No trained model found. Using rule-based scoring.")

    def _build_feature_vector(
        self,
        header_features: HeaderFeatures,
        content_features: ContentFeatures,
        url_features: URLFeatures,
        crawl_features: CrawlFeatures,
    ) -> np.ndarray:
        """Concatenate all feature vectors into a single array."""
        vector = (
            header_features.to_vector() +
            content_features.to_vector() +
            url_features.to_vector() +
            crawl_features.to_vector()
        )
        return np.array([vector], dtype=np.float32)

    def _rule_based_score(
        self,
        header_features: HeaderFeatures,
        content_features: ContentFeatures,
        url_features: URLFeatures,
        crawl_features: CrawlFeatures,
    ) -> Tuple[float, List[Explanation]]:
        """
        Rule-based weighted scoring when no trained model is available.
        Returns (phishing_probability, explanations).
        """
        explanations = []
        scores = {}

        # --- Header Risk (weight: 0.20) ---
        header_risk = 0.0
        
        # Auth failures increase risk
        auth_miss = 1.0 - header_features.auth_score
        header_risk += auth_miss * 0.3

        if header_features.display_name_mismatch > 0:
            header_risk += 0.25
            explanations.append(Explanation(
                "hdr_display_name_mismatch", 1.0, 0.15,
                FEATURE_LABELS["hdr_display_name_mismatch"]
            ))

        if header_features.has_reply_to_mismatch > 0:
            header_risk += 0.2
            explanations.append(Explanation(
                "hdr_reply_to_mismatch", 1.0, 0.12,
                FEATURE_LABELS["hdr_reply_to_mismatch"]
            ))

        if header_features.suspicious_sender_pattern > 0:
            header_risk += 0.15
            explanations.append(Explanation(
                "hdr_suspicious_sender", 1.0, 0.08,
                FEATURE_LABELS["hdr_suspicious_sender"]
            ))

        if header_features.auth_score >= 0.8:
            explanations.append(Explanation(
                "hdr_auth_score", header_features.auth_score, -0.1,
                "Email passed SPF/DKIM/DMARC authentication"
            ))

        scores["header"] = min(header_risk, 1.0)

        # --- Content Risk (weight: 0.45) ---
        content_risk = 0.0

        # Transformer is the strongest signal
        transformer_score = content_features.transformer_phishing_score
        content_risk += transformer_score * 0.6
        if transformer_score > 0.5:
            explanations.append(Explanation(
                "cnt_transformer_score", transformer_score,
                transformer_score * 0.3,
                FEATURE_LABELS["cnt_transformer_score"]
            ))
        elif transformer_score < 0.3:
            explanations.append(Explanation(
                "cnt_transformer_score", transformer_score,
                -(1.0 - transformer_score) * 0.2,
                "AI model classifies email as legitimate"
            ))

        # Keyword signals
        if content_features.urgency_count > 0:
            urgency_score = min(content_features.urgency_count / 5.0, 1.0)
            content_risk += urgency_score * 0.15
            explanations.append(Explanation(
                "cnt_urgency_count", content_features.urgency_count,
                urgency_score * 0.08,
                f"Found {int(content_features.urgency_count)} urgency keywords"
            ))

        if content_features.fear_count > 0:
            fear_score = min(content_features.fear_count / 4.0, 1.0)
            content_risk += fear_score * 0.1
            explanations.append(Explanation(
                "cnt_fear_count", content_features.fear_count,
                fear_score * 0.06,
                f"Found {int(content_features.fear_count)} fear-inducing words"
            ))

        if content_features.action_count > 0:
            action_score = min(content_features.action_count / 4.0, 1.0)
            content_risk += action_score * 0.1
            explanations.append(Explanation(
                "cnt_action_count", content_features.action_count,
                action_score * 0.06,
                f"Found {int(content_features.action_count)} action demand phrases"
            ))

        if content_features.reward_count > 0:
            reward_score = min(content_features.reward_count / 3.0, 1.0)
            content_risk += reward_score * 0.05
            explanations.append(Explanation(
                "cnt_reward_count", content_features.reward_count,
                reward_score * 0.04,
                f"Found {int(content_features.reward_count)} reward/bait phrases"
            ))

        scores["content"] = min(content_risk, 1.0)

        # --- URL Risk (weight: 0.35) ---
        url_risk = 0.0

        if url_features.has_ip_address > 0:
            url_risk += 0.3
            explanations.append(Explanation(
                "url_has_ip", 1.0, 0.2,
                FEATURE_LABELS["url_has_ip"]
            ))

        if url_features.typosquatting_score > 0.7:
            url_risk += 0.25
            explanations.append(Explanation(
                "url_typosquatting", url_features.typosquatting_score, 0.18,
                FEATURE_LABELS["url_typosquatting"]
            ))

        if url_features.suspicious_tld_count > 0:
            url_risk += 0.15
            explanations.append(Explanation(
                "url_suspicious_tld", url_features.suspicious_tld_count, 0.08,
                FEATURE_LABELS["url_suspicious_tld"]
            ))

        if url_features.non_https_count > 0 and url_features.num_urls > 0:
            url_risk += 0.1
            explanations.append(Explanation(
                "url_non_https", url_features.non_https_count, 0.05,
                f"{int(url_features.non_https_count)} non-HTTPS link(s)"
            ))

        if url_features.has_encoded_chars > 0:
            url_risk += 0.05

        # Crawl features add to URL risk
        if crawl_features.num_redirects >= 3:
            url_risk += 0.2
            explanations.append(Explanation(
                "crawl_num_redirects", crawl_features.num_redirects, 0.15,
                f"URL redirects {int(crawl_features.num_redirects)} times (excessive)"
            ))

        if crawl_features.final_domain_different > 0:
            url_risk += 0.15
            explanations.append(Explanation(
                "crawl_domain_changed", 1.0, 0.12,
                FEATURE_LABELS["crawl_domain_changed"]
            ))

        if crawl_features.has_login_form > 0:
            url_risk += 0.15
            explanations.append(Explanation(
                "crawl_has_login_form", 1.0, 0.1,
                FEATURE_LABELS["crawl_has_login_form"]
            ))

        if crawl_features.has_hidden_iframe > 0:
            url_risk += 0.1
            explanations.append(Explanation(
                "crawl_hidden_iframe", 1.0, 0.08,
                FEATURE_LABELS["crawl_hidden_iframe"]
            ))

        if crawl_features.form_action_external > 0:
            url_risk += 0.15
            explanations.append(Explanation(
                "crawl_form_external", 1.0, 0.12,
                FEATURE_LABELS["crawl_form_external"]
            ))

        scores["url"] = min(url_risk, 1.0)

        # --- Weighted Fusion ---
        final_probability = (
            scores["header"] * 0.20 +
            scores["content"] * 0.45 +
            scores["url"] * 0.35
        )
        final_probability = min(max(final_probability, 0.0), 1.0)

        # Sort explanations by absolute impact (most impactful first)
        explanations.sort(key=lambda e: abs(e.impact), reverse=True)

        return final_probability, explanations

    def predict(
        self,
        header_features: HeaderFeatures,
        content_features: ContentFeatures,
        url_features: URLFeatures,
        crawl_features: CrawlFeatures,
    ) -> Verdict:
        """
        Run the ensemble model and produce a verdict.

        Returns:
            Verdict with label, confidence, per-view scores, and SHAP explanations
        """
        if self.xgb_model is not None:
            # Use trained XGBoost model
            X = self._build_feature_vector(
                header_features, content_features, url_features, crawl_features
            )
            proba = self.xgb_model.predict_proba(X)[0]
            phishing_prob = float(proba[1]) if len(proba) > 1 else float(proba[0])

            # SHAP explanations
            explanations = []
            if self.shap_explainer is not None:
                try:
                    shap_values = self.shap_explainer.shap_values(X)
                    if isinstance(shap_values, list):
                        shap_vals = shap_values[1][0]  # Class 1 (phishing)
                    else:
                        shap_vals = shap_values[0]

                    for i, (name, val) in enumerate(zip(FEATURE_NAMES, shap_vals)):
                        if abs(val) > 0.01:  # Only include meaningful features
                            explanations.append(Explanation(
                                feature=name,
                                value=float(X[0][i]),
                                impact=float(val),
                                label=FEATURE_LABELS.get(name, name),
                            ))
                    explanations.sort(key=lambda e: abs(e.impact), reverse=True)
                except Exception as e:
                    print(f"[Ensemble] SHAP computation failed: {e}")

            # Calculate per-view scores from feature groups
            header_vec = header_features.to_vector()
            content_vec = content_features.to_vector()
            url_vec = url_features.to_vector()

            header_risk = 1.0 - header_features.auth_score
            content_risk = content_features.transformer_phishing_score
            url_risk = min((
                url_features.has_ip_address * 0.3 +
                url_features.typosquatting_score * 0.25 +
                crawl_features.has_login_form * 0.2 +
                (crawl_features.num_redirects / 5.0) * 0.15 +
                url_features.suspicious_tld_count * 0.1
            ), 1.0)

        else:
            # Rule-based fallback
            phishing_prob, explanations = self._rule_based_score(
                header_features, content_features, url_features, crawl_features
            )

            header_risk = 1.0 - header_features.auth_score
            content_risk = content_features.transformer_phishing_score
            url_risk = min((
                url_features.has_ip_address * 0.3 +
                url_features.typosquatting_score * 0.25 +
                crawl_features.has_login_form * 0.2 +
                (crawl_features.num_redirects / 5.0) * 0.15 +
                url_features.suspicious_tld_count * 0.1
            ), 1.0)

        # Determine verdict
        is_phishing = phishing_prob >= 0.5
        confidence = abs(phishing_prob - 0.5) * 2 * 100  # 0-100 scale

        # Flag for Active Learning if confidence is in the uncertain zone
        needs_feedback = confidence < 40.0  # Less than 40% confidence = uncertain

        return Verdict(
            label="Phishing" if is_phishing else "Legitimate",
            confidence=round(confidence, 1),
            phishing_probability=round(phishing_prob, 4),
            header_score=round(header_risk * 100, 1),
            content_score=round(content_risk * 100, 1),
            url_score=round(url_risk * 100, 1),
            needs_feedback=needs_feedback,
            explanations=explanations[:10],  # Top 10 explanations
        )
