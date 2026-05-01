"""
PhishGuard Pro v3 — FastAPI Backend
Multi-modal phishing detection with Active Learning feedback loop.
"""

import os
import asyncio
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel
from typing import List, Dict, Any, Optional

from auth import get_credentials
from fetcher import fetch_emails, get_user_profile
from header_analyzer import analyze_headers
from content_analyzer import ContentAnalyzer
from url_analyzer import analyze_urls, extract_urls, get_url_list
from url_crawler import URLCrawler, aggregate_crawl_features, CrawlFeatures
from ensemble import EnsembleModel
from database import db
from feedback_loop import FeedbackManager


# --- App Setup ---

app = FastAPI(
    title="PhishGuard Pro v3",
    description="Active Learning Phishing Detection with Human-in-the-Loop Feedback",
    version="3.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Serve screenshots as static files
os.makedirs("screenshots", exist_ok=True)
app.mount("/screenshots", StaticFiles(directory="screenshots"), name="screenshots")


# --- Global Models ---

content_analyzer = ContentAnalyzer()
url_crawler = URLCrawler(screenshot_dir="screenshots")
ensemble_model = None
feedback_manager = None


@app.on_event("startup")
def load_models():
    """Load all models and initialize database on server startup."""
    global ensemble_model, feedback_manager

    print("=" * 60)
    print("  PhishGuard Pro v3 - Active Learning Engine")
    print("=" * 60)

    # Connect to PostgreSQL
    db.connect()

    # Initialize feedback manager
    feedback_manager = FeedbackManager(db)

    # Load the transformer model
    content_analyzer.load_model()

    # Load the ensemble model (or fallback to rule-based)
    ensemble_model = EnsembleModel(model_dir="models")

    print("=" * 60)
    print("  All models loaded. Server ready.")
    if db.is_connected:
        print("  PostgreSQL: Connected [OK]  Active Learning: Enabled [OK]")
    else:
        print("  PostgreSQL: Disconnected [FAIL]  Active Learning: Disabled")
    print("=" * 60)


@app.on_event("shutdown")
async def cleanup():
    """Clean up resources."""
    await url_crawler.close()
    db.close()


# --- Request/Response Models ---

class EmailRequest(BaseModel):
    subject: str
    body: str
    raw_headers: Optional[Dict[str, str]] = None

class URLCrawlRequest(BaseModel):
    url: str

class ManualAnalysisRequest(BaseModel):
    subject: str
    body: str
    sender: Optional[str] = ""
    email_id: Optional[str] = None
    raw_headers: Optional[Dict[str, str]] = None
    crawl_urls: bool = True

class FeedbackRequest(BaseModel):
    email_id: str
    label: str  # 'phishing' or 'legitimate'
    email_text: Optional[str] = ""


# --- Auth Endpoints ---

@app.get("/api/auth/status")
def check_auth_status():
    try:
        if os.path.exists('token.json'):
            # Verify the token is actually valid (not just present)
            from google.oauth2.credentials import Credentials
            creds = Credentials.from_authorized_user_file('token.json')
            if creds and (creds.valid or creds.refresh_token):
                return {"authenticated": True, "requires_authorization": False}
        return {"authenticated": False, "requires_authorization": True}
    except Exception as e:
        return {"authenticated": False, "error": str(e)}


@app.get("/api/auth/connect")
def initiate_auth():
    """Trigger Google OAuth flow. Always starts fresh if no token present."""
    try:
        # If token exists but is expired and unrefreshable, delete it first
        if os.path.exists('token.json'):
            try:
                from google.oauth2.credentials import Credentials
                creds = Credentials.from_authorized_user_file('token.json')
                if creds and (creds.valid or (creds.expired and creds.refresh_token)):
                    # Existing token is usable — just refresh and return
                    creds = get_credentials()
                    return {"authenticated": creds and creds.valid}
            except Exception:
                # Token is corrupted/unreadable — delete and re-auth
                os.remove('token.json')
        # No valid token — launch fresh OAuth browser flow
        creds = get_credentials()
        return {"authenticated": creds and creds.valid}
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/api/auth/logout")
def logout():
    """Delete the stored OAuth token, forcing re-authentication on next login."""
    try:
        if os.path.exists('token.json'):
            os.remove('token.json')
            print("[Auth] Token deleted — user logged out.")
            return {"success": True, "message": "Logged out. Token deleted."}
        return {"success": True, "message": "Already logged out."}
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/api/auth/profile")
def get_profile():
    """Return the authenticated Google user's profile (name, email, initials)."""
    try:
        creds = get_credentials()
        if not creds or not creds.valid:
            raise HTTPException(status_code=401, detail="Not authenticated")
        profile = get_user_profile(creds)
        return profile
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


# --- Email Endpoints ---

@app.get("/api/emails")
def get_emails():
    try:
        creds = get_credentials()
        if not creds or not creds.valid:
            raise HTTPException(status_code=401, detail="Not authenticated with Google")
        emails = fetch_emails(creds, max_results=10)
        return {"emails": emails}
    except HTTPException:
        raise
    except Exception as e:
        import traceback
        traceback.print_exc()
        raise HTTPException(status_code=500, detail=str(e))


# --- Analysis Endpoints ---

@app.post("/api/analyze")
async def analyze_email(req: ManualAnalysisRequest):
    """
    Full multi-modal analysis of an email.
    Runs all three analysis views, produces a fused verdict,
    and saves to database for Active Learning.
    """
    global ensemble_model

    if ensemble_model is None:
        raise HTTPException(status_code=503, detail="Models not loaded yet")

    try:
        # --- View 1: Header Analysis ---
        headers = req.raw_headers or {}
        if 'From' not in headers and req.sender:
            headers['From'] = req.sender

        header_features = analyze_headers(headers)

        # --- View 2: Content Analysis (DistilBERT + Keywords) ---
        content_features = content_analyzer.analyze(req.subject, req.body)

        # --- View 3: URL Analysis ---
        url_features = analyze_urls(req.body)
        urls = extract_urls(req.body)
        url_list = get_url_list(req.body)

        # --- View 3b: Active URL Crawling ---
        crawl_results = []
        crawl_features = CrawlFeatures()

        if req.crawl_urls and urls:
            try:
                crawl_results_raw = await url_crawler.crawl_urls(urls[:3])
                crawl_results = [r.to_dict() for r in crawl_results_raw]
                crawl_features = aggregate_crawl_features(crawl_results_raw)
            except Exception as crawl_err:
                print(f"[API] URL crawling failed: {crawl_err}")

        # --- Fusion: Ensemble Verdict ---
        verdict = ensemble_model.predict(
            header_features, content_features, url_features, crawl_features
        )

        # Determine uncertainty from content analyzer
        is_uncertain = content_features.is_uncertain

        # --- Save to Database (for Active Learning) ---
        email_id = req.email_id or f"manual-{hash(req.subject + req.body[:100])}"
        if db.is_connected:
            db.save_analysis(
                email_id=email_id,
                subject=req.subject,
                body=req.body[:5000],
                sender=req.sender or "",
                verdict=verdict.label,
                confidence=verdict.confidence,
                phishing_prob=verdict.phishing_probability,
                header_score=verdict.header_score,
                content_score=verdict.content_score,
                url_score=verdict.url_score,
                is_uncertain=is_uncertain,
            )

        return {
            "verdict": {
                **verdict.to_dict(),
                "needs_feedback": is_uncertain,
                "feedback_reason": "Model confidence is in the uncertain zone (40-70%)" if is_uncertain else None,
            },
            "views": {
                "header": {
                    "features": header_features.to_dict(),
                    "score": verdict.header_score,
                },
                "content": {
                    "features": content_features.to_dict(),
                    "score": verdict.content_score,
                    "is_uncertain": is_uncertain,
                },
                "url": {
                    "features": url_features.to_dict(),
                    "urls_found": url_list,
                    "score": verdict.url_score,
                },
                "crawl": {
                    "results": crawl_results,
                    "features": crawl_features.to_dict(),
                },
            },
            "email_id": email_id,
        }

    except Exception as e:
        import traceback
        traceback.print_exc()
        raise HTTPException(status_code=500, detail=str(e))


# --- Feedback Endpoints (Active Learning) ---

@app.post("/api/feedback")
def submit_feedback(req: FeedbackRequest):
    """Submit user label for an email (the core of Active Learning)."""
    if feedback_manager is None:
        raise HTTPException(status_code=503, detail="Feedback system not initialized")

    if not db.is_connected:
        raise HTTPException(status_code=503, detail="Database not connected")

    result = feedback_manager.submit_feedback(
        email_id=req.email_id,
        user_label=req.label,
        email_text=req.email_text,
    )

    if not result.get("success"):
        raise HTTPException(status_code=400, detail=result.get("error", "Unknown error"))

    return result


@app.get("/api/feedback/stats")
def get_feedback_stats():
    """Get feedback statistics for the dashboard."""
    if not db.is_connected:
        return {"available": False, "message": "Database not connected"}

    stats = db.get_feedback_stats()
    return stats


@app.get("/api/feedback/uncertain")
def get_uncertain_emails():
    """Get emails flagged for user review (40-70% confidence zone)."""
    if not db.is_connected:
        return {"emails": [], "message": "Database not connected"}

    emails = db.get_uncertain_emails(limit=50)
    return {"emails": emails, "count": len(emails)}


# --- Retrain Endpoints ---

@app.post("/api/retrain")
def trigger_retrain():
    """Manually trigger model retraining."""
    if feedback_manager is None:
        raise HTTPException(status_code=503, detail="Feedback system not initialized")

    result = feedback_manager.manual_retrain()
    if not result.get("success"):
        raise HTTPException(status_code=409, detail=result.get("error"))

    return result


@app.get("/api/retrain/status")
def get_retrain_status():
    """Get retraining status and history."""
    if feedback_manager is None:
        return {"available": False}

    return feedback_manager.get_status()


# --- URL Crawl ---

@app.post("/api/crawl-url")
async def crawl_single_url(req: URLCrawlRequest):
    """Crawl a single URL on-demand and return analysis."""
    try:
        result = await url_crawler.crawl_url(req.url)
        return result.to_dict()
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


# --- Model Status ---

@app.get("/api/model/status")
def model_status():
    """Check the status of all loaded models and systems."""
    return {
        "transformer_loaded": content_analyzer._loaded,
        "transformer_model": "cybersectony/phishing-email-detection-distilbert_v2.4.1",
        "ensemble_mode": "xgboost" if ensemble_model and ensemble_model.xgb_model else "rule-based",
        "shap_available": ensemble_model.shap_explainer is not None if ensemble_model else False,
        "crawler_available": True,
        "database_connected": db.is_connected,
        "active_learning_enabled": db.is_connected,
        "is_retraining": feedback_manager.is_retraining if feedback_manager else False,
    }


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)
