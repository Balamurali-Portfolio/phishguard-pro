"""
Mega Training Pipeline — Multi-Dataset XGBoost Ensemble Training
Downloads and merges 5 high-quality phishing datasets from HuggingFace for
state-of-the-art 2026 phishing detection accuracy.

Datasets:
  1. puyang2025/seven-phishing-email-datasets     (203K — 7 merged corpora)
  2. cybersectony/PhishingEmailDetectionv2.0       (22.6K emails)
  3. Dizzzy0x00/LLMGen-Phishing-Email-Dataset      (6.8K — LLM-generated phishing)
  4. ealvaradob/phishing-dataset                   (~18K — balanced baseline)
  5. SetFit/enron_spam                             (~33K — corporate email gold standard)
"""

import os
import sys
import time
import json
import math
import hashlib
import numpy as np
import pandas as pd
from sklearn.model_selection import cross_val_score, StratifiedKFold, train_test_split
from sklearn.metrics import classification_report, f1_score, accuracy_score
from xgboost import XGBClassifier

from content_analyzer import clean_email_text, _count_keywords
from content_analyzer import URGENCY_KEYWORDS, FEAR_KEYWORDS, ACTION_KEYWORDS, REWARD_KEYWORDS
from url_analyzer import analyze_urls
from header_analyzer import HeaderFeatures
from url_crawler import CrawlFeatures


def _text_entropy(text: str) -> float:
    """Calculate Shannon entropy of text."""
    if not text:
        return 0.0
    freq = {}
    for char in text.lower():
        freq[char] = freq.get(char, 0) + 1
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in freq.values())


def extract_training_features(subject: str, body: str) -> list:
    """
    Extract a full 40-dimensional feature vector from an email for training.
    Header and crawl features are set to neutral defaults since
    training data doesn't have live headers or crawlable URLs.
    """
    # Header features — neutral defaults (8 features)
    header_vec = HeaderFeatures().to_vector()

    # Content features (7 features — no transformer score during training)
    clean_body = clean_email_text(body)
    full_text = f"{subject} {clean_body}".strip()

    transformer_score = 0.5  # Neutral — rely on ensemble's own judgment
    urgency = float(_count_keywords(full_text, URGENCY_KEYWORDS))
    fear = float(_count_keywords(full_text, FEAR_KEYWORDS))
    action = float(_count_keywords(full_text, ACTION_KEYWORDS))
    reward = float(_count_keywords(full_text, REWARD_KEYWORDS))
    entropy = _text_entropy(full_text)
    excl_ratio = full_text.count('!') / max(len(full_text), 1)

    content_vec = [transformer_score, urgency, fear, action, reward, entropy, excl_ratio]

    # URL features (15 features)
    url_features = analyze_urls(body)
    url_vec = url_features.to_vector()

    # Crawl features — neutral defaults (10 features)
    crawl_vec = CrawlFeatures().to_vector()

    return header_vec + content_vec + url_vec + crawl_vec


# --- Dataset Loaders ---

def load_seven_phishing_datasets() -> pd.DataFrame:
    """Dataset 1: puyang2025/seven-phishing-email-datasets (203K samples)"""
    print("  [1/5] Loading puyang2025/seven-phishing-email-datasets (203K)...")
    try:
        from datasets import load_dataset
        ds = load_dataset("puyang2025/seven-phishing-email-datasets", split="train")
        df = ds.to_pandas()

        # Schema: text, subject, label (0=ham, 1=phishing), sender, receiver, date, urls, dataset_name
        df = df[['text', 'label']].copy()
        df['text'] = df['text'].fillna("")
        df = df[df['text'].str.len() > 10]  # Remove empty/tiny entries
        print(f"    → Loaded {len(df)} samples. Labels: {df['label'].value_counts().to_dict()}")
        return df
    except Exception as e:
        print(f"    → FAILED: {e}")
        return pd.DataFrame(columns=['text', 'label'])


def load_cybersectony_dataset() -> pd.DataFrame:
    """Dataset 2: cybersectony/PhishingEmailDetectionv2.0 (200K, but only ~22K emails)"""
    print("  [2/5] Loading cybersectony/PhishingEmailDetectionv2.0...")
    try:
        from datasets import load_dataset
        ds = load_dataset("cybersectony/PhishingEmailDetectionv2.0", split="train")
        df = ds.to_pandas()

        # Schema: content, labels (0=legitimate_email, 1=phishing_email, 2=legitimate_url, 3=phishing_url)
        # We only want email samples (labels 0 and 1)
        df = df[df['labels'].isin([0, 1])].copy()
        df = df.rename(columns={'content': 'text', 'labels': 'label'})
        df = df[['text', 'label']]
        df['text'] = df['text'].fillna("")
        df = df[df['text'].str.len() > 20]  # Filter out URL-only entries that slipped through
        print(f"    → Loaded {len(df)} email samples. Labels: {df['label'].value_counts().to_dict()}")
        return df
    except Exception as e:
        print(f"    → FAILED: {e}")
        return pd.DataFrame(columns=['text', 'label'])


def load_llmgen_dataset() -> pd.DataFrame:
    """Dataset 3: Dizzzy0x00/LLMGen-Phishing-Email-Dataset (6.8K — AI-generated phishing)"""
    print("  [3/5] Loading Dizzzy0x00/LLMGen-Phishing-Email-Dataset (6.8K AI-gen)...")
    try:
        from datasets import load_dataset
        ds = load_dataset("Dizzzy0x00/LLMGen-Phishing-Email-Dataset", split="train")
        df = ds.to_pandas()

        # Schema: content, label (0=legitimate, 1=phishing)
        df = df.rename(columns={'content': 'text'})
        df = df[['text', 'label']]
        df['text'] = df['text'].fillna("")
        df = df[df['text'].str.len() > 10]
        print(f"    → Loaded {len(df)} samples. Labels: {df['label'].value_counts().to_dict()}")
        return df
    except Exception as e:
        print(f"    → FAILED: {e}")
        return pd.DataFrame(columns=['text', 'label'])


def load_ealvaradob_dataset() -> pd.DataFrame:
    """Dataset 4: ealvaradob/phishing-dataset (~18K — balanced baseline)"""
    print("  [4/5] Loading ealvaradob/phishing-dataset...")
    try:
        from datasets import load_dataset
        ds = load_dataset("ealvaradob/phishing-dataset", "email", split="train")
        df = ds.to_pandas()

        # Schema: text, label (0=benign, 1=phishing)
        df = df[['text', 'label']].copy()
        df['text'] = df['text'].fillna("")
        df = df[df['text'].str.len() > 10]
        print(f"    → Loaded {len(df)} samples. Labels: {df['label'].value_counts().to_dict()}")
        return df
    except Exception as e:
        print(f"    → FAILED: {e}")
        return pd.DataFrame(columns=['text', 'label'])


def load_enron_dataset() -> pd.DataFrame:
    """Dataset 5: SetFit/enron_spam (~33K — corporate email gold standard)"""
    print("  [5/5] Loading SetFit/enron_spam (33K corporate emails)...")
    try:
        from datasets import load_dataset
        ds = load_dataset("SetFit/enron_spam")
        df = ds['train'].to_pandas()

        # Schema: text, label (0=ham, 1=spam)
        df = df[['text', 'label']].copy()
        df['text'] = df['text'].fillna("")
        df = df[df['text'].str.len() > 10]

        # Inject synthetic modern HAM to fix Enron's domain shift (2001 vs 2026)
        synthetic_modern_ham = [
            "<!DOCTYPE html><html><body>Unsubscribe from this newsletter. Manage your preferences. Click here to view in browser. Privacy policy.</body></html>",
            "Subject: Weekly Digest. Here are your top alerts and notifications for the week! Follow us on Twitter and LinkedIn. Copyright 2026.",
            "Your order has shipped! Track your package here. If you have questions, please contact support. View online.",
            "We respect your privacy, if this e-mail has been sent to you by error or you no longer wish to receive email, open the following link in a browser to unsubscribe",
            "It looks like your email client might not support HTML formatted email. Try opening this email in another email client.",
            "Jobs with no degree requirement and salary. Apply now! Update your preferences here. Unsubscribe.",
            "Your monthly statement is ready. Log in to your account to view details. This is an automated message, please do not reply.",
            "Meeting reminder: Team standup at 10 AM tomorrow. Join via Google Meet link. See you there!",
            "Thank you for your purchase. Your receipt has been attached. If you did not make this purchase, contact us.",
            "GitHub notification: @username mentioned you in a pull request review. Click to see the discussion.",
        ]
        # Multiply to give it enough weight against 30K+ samples
        synthetic_df = pd.DataFrame({
            'text': synthetic_modern_ham * 500,
            'label': [0] * (len(synthetic_modern_ham) * 500),
        })
        df = pd.concat([df, synthetic_df], ignore_index=True)

        print(f"    → Loaded {len(df)} samples (incl. synthetic). Labels: {df['label'].value_counts().to_dict()}")
        return df
    except Exception as e:
        print(f"    → FAILED: {e}")
        return pd.DataFrame(columns=['text', 'label'])


def deduplicate_by_hash(df: pd.DataFrame) -> pd.DataFrame:
    """Deduplicate emails by content hash to prevent data leakage."""
    df['_hash'] = df['text'].apply(lambda x: hashlib.md5(x.encode('utf-8', errors='ignore')).hexdigest())
    original_len = len(df)
    df = df.drop_duplicates(subset='_hash').drop(columns=['_hash'])
    removed = original_len - len(df)
    if removed > 0:
        print(f"  → Removed {removed} duplicates ({original_len} → {len(df)})")
    return df


def load_user_feedback() -> pd.DataFrame:
    """Load user feedback from PostgreSQL for incremental learning."""
    print("  [Feedback] Loading user feedback from database...")
    try:
        from database import db
        db.connect()
        feedback = db.get_all_feedback_for_training()
        if feedback:
            df = pd.DataFrame(feedback)[['text', 'label']]
            df = df[df['text'].str.len() > 10]
            print(f"    → Loaded {len(df)} user-labeled samples. Labels: {df['label'].value_counts().to_dict()}")
            return df
        else:
            print("    → No user feedback available yet.")
            return pd.DataFrame(columns=['text', 'label'])
    except Exception as e:
        print(f"    → Could not load feedback: {e}")
        return pd.DataFrame(columns=['text', 'label'])


# --- Main Training Function ---

def train(include_feedback: bool = True, max_samples_per_dataset: int = None):
    """
    Train the XGBoost ensemble model on 5 merged datasets.
    
    Args:
        include_feedback: Whether to include user feedback data
        max_samples_per_dataset: Cap per dataset (useful for quick testing)
    """
    print("=" * 70)
    print("  PhishGuard Pro v3 — Mega Multi-Dataset Training Pipeline")
    print("=" * 70)

    # --- Load All Datasets ---
    print("\n[1/5] Loading datasets from HuggingFace...")
    start_time = time.time()

    datasets = []
    loaders = [
        ("seven-phishing", load_seven_phishing_datasets),
        ("cybersectony", load_cybersectony_dataset),
        ("llmgen", load_llmgen_dataset),
        ("ealvaradob", load_ealvaradob_dataset),
        ("enron", load_enron_dataset),
    ]

    for name, loader in loaders:
        try:
            df = loader()
            if max_samples_per_dataset and len(df) > max_samples_per_dataset:
                df = df.sample(n=max_samples_per_dataset, random_state=42)
                print(f"    → Capped {name} to {max_samples_per_dataset} samples")
            if len(df) > 0:
                df['source'] = name
                datasets.append(df)
        except Exception as e:
            print(f"  ERROR loading {name}: {e}")

    # Load user feedback if available
    if include_feedback:
        try:
            feedback_df = load_user_feedback()
            if len(feedback_df) > 0:
                feedback_df['source'] = 'user_feedback'
                # Multiply user feedback 10x to give it strong weight
                feedback_weighted = pd.concat([feedback_df] * 10, ignore_index=True)
                datasets.append(feedback_weighted)
                print(f"  → User feedback weighted 10x: {len(feedback_weighted)} samples")
        except Exception:
            pass

    if not datasets:
        print("\n  FATAL: No datasets loaded. Aborting training.")
        return

    # --- Merge & Deduplicate ---
    print("\n[2/5] Merging and deduplicating...")
    combined = pd.concat(datasets, ignore_index=True)
    print(f"  → Combined: {len(combined)} samples")
    print(f"  → Per source: {combined['source'].value_counts().to_dict()}")

    combined = deduplicate_by_hash(combined)

    # Ensure labels are binary (0 or 1)
    combined['label'] = combined['label'].astype(int)
    combined = combined[combined['label'].isin([0, 1])]

    print(f"\n  Final dataset: {len(combined)} samples")
    print(f"  Label distribution: {combined['label'].value_counts().to_dict()}")

    load_time = time.time() - start_time
    print(f"  Dataset loading took {load_time:.1f}s")

    # --- Feature Extraction ---
    print(f"\n[3/5] Extracting features from {len(combined)} samples...")
    feature_start = time.time()

    texts = combined['text'].tolist()
    labels = combined['label'].tolist()

    features = []
    for i, text in enumerate(texts):
        if (i + 1) % 2000 == 0 or i == 0:
            elapsed = time.time() - feature_start
            rate = (i + 1) / max(elapsed, 0.1)
            remaining = (len(texts) - i) / max(rate, 0.1)
            print(f"  Processed {i + 1}/{len(texts)} ({rate:.0f} samples/sec, ~{remaining:.0f}s remaining)")

        # Split subject from body if possible
        subject = ""
        body = text
        if text.lower().startswith("subject:"):
            parts = text.split("\n", 1)
            subject = parts[0].replace("Subject:", "").replace("subject:", "").strip()
            body = parts[1] if len(parts) > 1 else ""

        feat_vec = extract_training_features(subject, body)
        features.append(feat_vec)

    X = np.array(features, dtype=np.float32)
    y = np.array(labels, dtype=np.int32)

    feature_time = time.time() - feature_start
    print(f"\n  Feature matrix shape: {X.shape}")
    print(f"  Feature extraction took {feature_time:.1f}s")

    # --- Train/Test Split ---
    print("\n[4/5] Training XGBoost Classifier...")

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.15, random_state=42, stratify=y
    )
    print(f"  Train: {len(X_train)}, Test: {len(X_test)}")

    # Pre-training accuracy (if previous model exists)
    accuracy_before = None
    f1_before = None
    model_path = "models/ensemble_xgb.json"
    if os.path.exists(model_path):
        try:
            old_model = XGBClassifier()
            old_model.load_model(model_path)
            old_preds = old_model.predict(X_test)
            accuracy_before = accuracy_score(y_test, old_preds)
            f1_before = f1_score(y_test, old_preds)
            print(f"  Previous model — Accuracy: {accuracy_before:.4f}, F1: {f1_before:.4f}")
        except Exception:
            pass

    # Train new model
    model = XGBClassifier(
        n_estimators=500,
        max_depth=8,
        learning_rate=0.03,
        subsample=0.8,
        colsample_bytree=0.8,
        eval_metric='logloss',
        use_label_encoder=False,
        random_state=42,
        n_jobs=-1,
    )

    # 5-Fold Cross Validation
    print("\n  Running 5-Fold Cross Validation...")
    cv = StratifiedKFold(n_splits=5, shuffle=True, random_state=42)
    cv_scores = cross_val_score(model, X_train, y_train, cv=cv, scoring='f1', n_jobs=-1)
    print(f"  CV F1 Scores: {[f'{s:.4f}' for s in cv_scores]}")
    print(f"  Mean F1: {cv_scores.mean():.4f} ± {cv_scores.std():.4f}")

    # Train on full training set
    print("\n  Training final model...")
    train_start = time.time()
    model.fit(X_train, y_train)
    train_time = time.time() - train_start
    print(f"  Training took {train_time:.1f}s")

    # Evaluate on held-out test set
    test_preds = model.predict(X_test)
    accuracy_after = accuracy_score(y_test, test_preds)
    f1_after = f1_score(y_test, test_preds)

    print(f"\n  Test Results:")
    print(f"    Accuracy: {accuracy_after:.4f}")
    print(f"    F1 Score: {f1_after:.4f}")
    print(f"\n  Classification Report:")
    print(classification_report(y_test, test_preds, target_names=["Legitimate", "Phishing"]))

    if accuracy_before is not None:
        acc_delta = accuracy_after - accuracy_before
        f1_delta = f1_after - f1_before
        print(f"  Improvement: Accuracy {acc_delta:+.4f}, F1 {f1_delta:+.4f}")

    # --- Save Model ---
    print("\n[5/5] Saving model...")
    os.makedirs("models", exist_ok=True)
    model.save_model(model_path)
    print(f"  Model saved to {model_path}")

    # Feature importance
    importances = model.feature_importances_
    try:
        from ensemble import FEATURE_NAMES
        top_features = sorted(
            zip(FEATURE_NAMES, importances),
            key=lambda x: x[1], reverse=True
        )[:10]

        print("\n  Top 10 Most Important Features:")
        for name, imp in top_features:
            print(f"    {name}: {imp:.4f}")
    except Exception:
        pass

    total_time = time.time() - start_time
    print(f"\n{'=' * 70}")
    print(f"  Training complete! Total time: {total_time:.1f}s")
    print(f"  Accuracy: {accuracy_after:.4f} | F1: {f1_after:.4f}")
    print(f"  Model: {model_path}")
    print(f"{'=' * 70}")

    # Save retrain record to database
    try:
        from database import db
        db.connect()
        db.save_retrain_record(
            trigger_type="manual",
            num_new_labels=0,
            total_samples=len(X),
            accuracy_before=accuracy_before,
            accuracy_after=accuracy_after,
            f1_before=f1_before,
            f1_after=f1_after,
            model_version=f"v3-{int(time.time())}",
            duration_secs=total_time,
        )
    except Exception:
        pass

    return {
        "accuracy": accuracy_after,
        "f1": f1_after,
        "samples": len(X),
        "accuracy_delta": (accuracy_after - accuracy_before) if accuracy_before else None,
    }


if __name__ == "__main__":
    # Quick mode for testing: cap each dataset at 5000 samples
    quick = "--quick" in sys.argv
    max_samples = 5000 if quick else None
    
    if quick:
        print("*** QUICK MODE: Capping each dataset at 5000 samples ***\n")

    train(max_samples_per_dataset=max_samples)
