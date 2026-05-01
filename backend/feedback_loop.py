"""
Feedback Loop Manager — Active Learning Core
Handles user feedback collection, auto-retrain triggers, and model versioning.
This is the "magic" part of the Human-in-the-Loop system.
"""

import os
import time
import threading
from typing import Dict, Optional
from datetime import datetime


class FeedbackManager:
    """
    Manages the Active Learning feedback loop:
    1. Collects user labels (phishing/legitimate) for uncertain emails
    2. Tracks label count since last retrain
    3. Auto-triggers retraining when ≥50 new labels accumulate
    4. Manages model versioning
    """

    def __init__(self, db):
        self.db = db
        self._retrain_lock = threading.Lock()
        self._is_retraining = False
        self._retrain_progress = ""
        self.retrain_threshold = 50  # Auto-retrain after this many labels

    @property
    def is_retraining(self) -> bool:
        return self._is_retraining

    @property
    def retrain_progress(self) -> str:
        return self._retrain_progress

    def submit_feedback(self, email_id: str, user_label: str, email_text: str = "") -> Dict:
        """
        Submit user feedback for an email.
        After saving, checks if auto-retrain should be triggered.
        
        Args:
            email_id: The email's unique ID
            user_label: 'phishing' or 'legitimate'
            email_text: The email content (for retraining)
            
        Returns:
            Dict with feedback status and retrain info
        """
        if user_label not in ('phishing', 'legitimate'):
            return {"success": False, "error": "Label must be 'phishing' or 'legitimate'"}

        # Save to database
        success = self.db.save_feedback(
            email_id=email_id,
            user_label=user_label,
            email_text=email_text,
        )

        if not success:
            return {"success": False, "error": "Failed to save to database"}

        # Check auto-retrain trigger
        stats = self.db.get_feedback_stats()
        since_retrain = stats.get('since_last_retrain', 0)
        needs_retrain = since_retrain >= self.retrain_threshold

        result = {
            "success": True,
            "label": user_label,
            "email_id": email_id,
            "total_since_retrain": since_retrain,
            "retrain_threshold": self.retrain_threshold,
            "retrain_triggered": False,
        }

        # Auto-trigger retraining if threshold reached
        if needs_retrain and not self._is_retraining:
            result["retrain_triggered"] = True
            result["message"] = f"Auto-retrain triggered! ({since_retrain} new labels ≥ {self.retrain_threshold} threshold)"
            # Run retrain in background thread
            thread = threading.Thread(
                target=self._background_retrain,
                args=("auto", since_retrain),
                daemon=True
            )
            thread.start()
        else:
            remaining = self.retrain_threshold - since_retrain
            result["message"] = f"Label saved. {remaining} more labels until auto-retrain."

        return result

    def manual_retrain(self) -> Dict:
        """Manually trigger a retraining session."""
        if self._is_retraining:
            return {
                "success": False,
                "error": "Retraining is already in progress",
                "progress": self._retrain_progress,
            }

        stats = self.db.get_feedback_stats()
        since_retrain = stats.get('since_last_retrain', 0)

        # Run retrain in background
        thread = threading.Thread(
            target=self._background_retrain,
            args=("manual", since_retrain),
            daemon=True
        )
        thread.start()

        return {
            "success": True,
            "message": f"Retraining started with {since_retrain} new user labels.",
            "new_labels": since_retrain,
        }

    def _background_retrain(self, trigger_type: str, num_new_labels: int):
        """Run retraining in a background thread."""
        if not self._retrain_lock.acquire(blocking=False):
            print("[FeedbackManager] Retrain already in progress, skipping.")
            return

        self._is_retraining = True
        self._retrain_progress = "Initializing retraining..."
        start_time = time.time()

        try:
            self._retrain_progress = "Loading datasets and user feedback..."
            print(f"\n[FeedbackManager] Starting {trigger_type} retrain with {num_new_labels} new labels...")

            # Import and run the training pipeline
            from train_pipeline import train
            
            self._retrain_progress = "Training model on merged datasets..."
            result = train(include_feedback=True)

            duration = time.time() - start_time

            if result:
                self._retrain_progress = "Saving retrain history..."
                self.db.save_retrain_record(
                    trigger_type=trigger_type,
                    num_new_labels=num_new_labels,
                    total_samples=result.get('samples', 0),
                    accuracy_before=None,
                    accuracy_after=result.get('accuracy'),
                    f1_before=None,
                    f1_after=result.get('f1'),
                    model_version=f"v3-{int(time.time())}",
                    duration_secs=duration,
                    status="completed",
                )
                self._retrain_progress = f"Retrain complete! Accuracy: {result['accuracy']:.4f}"
                print(f"[FeedbackManager] Retrain complete in {duration:.1f}s. Accuracy: {result['accuracy']:.4f}")
            else:
                self.db.save_retrain_record(
                    trigger_type=trigger_type,
                    num_new_labels=num_new_labels,
                    total_samples=0,
                    status="failed",
                    error_message="Training returned no result",
                    duration_secs=duration,
                )
                self._retrain_progress = "Retrain failed."

        except Exception as e:
            duration = time.time() - start_time
            error_msg = str(e)
            print(f"[FeedbackManager] Retrain failed: {error_msg}")
            self._retrain_progress = f"Retrain failed: {error_msg}"

            try:
                self.db.save_retrain_record(
                    trigger_type=trigger_type,
                    num_new_labels=num_new_labels,
                    total_samples=0,
                    status="failed",
                    error_message=error_msg,
                    duration_secs=duration,
                )
            except Exception:
                pass

        finally:
            self._is_retraining = False
            self._retrain_lock.release()

    def get_status(self) -> Dict:
        """Get the current status of the feedback loop."""
        stats = self.db.get_feedback_stats() if self.db.is_connected else {}

        return {
            "db_connected": self.db.is_connected,
            "is_retraining": self._is_retraining,
            "retrain_progress": self._retrain_progress,
            "retrain_threshold": self.retrain_threshold,
            "feedback_stats": stats,
            "retrain_history": self.db.get_retrain_history(5) if self.db.is_connected else [],
        }
