# PhishGuard Pro v3 — Active Learning Phishing Detection System

A production-grade phishing detection pipeline with **Human-in-the-Loop (HITL) Active Learning** that fuses **Header Analysis**, **DistilBERT NLP**, **Active URL Crawling**, and **User Feedback** into a self-improving ensemble.

## Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│                        Gmail API (OAuth2)                       │
│                     Watch / Fetch Emails                        │
└───────────────────────────┬─────────────────────────────────────┘
                            │
           ┌────────────────┼────────────────┐
           │                │                │
    ┌──────▼──────┐  ┌──────▼───────┐  ┌─────▼──────┐
    │ Header View │  │ Content View │  │  URL View  │
    │ SPF/DKIM/   │  │ DistilBERT   │  │  Features  │
    │ DMARC       │  │ + Keywords   │  │  + Crawler │
    └──────┬──────┘  └──────┬───────┘  └─────┬──────┘
           └────────────────┼────────────────┘
                            │
                   ┌────────▼────────┐
                   │ XGBoost Ensemble│
                   │ + SHAP Explain  │
                   └────────┬────────┘
                            │
              ┌─────────────┼─────────────┐
              │                           │
    ┌─────────▼──────────┐   ┌────────────▼───────────┐
    │  High Confidence   │   │   Uncertain (40-70%)   │
    │  Auto-classify     │   │   → User Review Queue  │
    └────────────────────┘   └────────────┬───────────┘
                                          │
                              ┌───────────▼───────────┐
                              │   User Feedback       │
                              │   ✅ Safe / ⚠️ Phish  │
                              └───────────┬───────────┘
                                          │
                              ┌───────────▼───────────┐
                              │   PostgreSQL DB       │
                              │   Feedback Store      │
                              └───────────┬───────────┘
                                          │
                         ┌────────────────▼────────────────┐
                         │   ≥50 Labels → Auto-Retrain    │
                         │   XGBoost on 5 Datasets (+FB)  │
                         └────────────────────────────────-┘
```

## Training Datasets (280K+ samples)

| Dataset | Samples | Source |
|---------|---------|--------|
| puyang2025/seven-phishing-email-datasets | 203K | 7 merged corpora (Enron, TREC, CEAS, etc.) |
| cybersectony/PhishingEmailDetectionv2.0 | 22.6K | Modern phishing emails (2024) |
| Dizzzy0x00/LLMGen-Phishing-Email-Dataset | 6.8K | AI-generated phishing (2025) |
| ealvaradob/phishing-dataset | ~18K | Balanced baseline |
| SetFit/enron_spam | ~33K | Corporate email gold standard |

## Quick Start

### Prerequisites
- Python 3.10+
- PostgreSQL running on localhost:5432
- Node.js 18+

### Database Setup
```sql
CREATE DATABASE phishguard;
```

### Backend
```bash
cd backend
python -m venv venv
.\venv\Scripts\activate
pip install -r requirements.txt
python train_pipeline.py   # Train the model (first time)
python api.py              # Start the server
```

### Frontend
```bash
cd frontend
npm install
npm run dev
```

Then open http://localhost:5173

## Features
- **SPF/DKIM/DMARC** header authentication analysis
- **DistilBERT** phishing detection (cybersectony model)
- **Static URL analysis** (entropy, typosquatting, suspicious TLDs)
- **Active URL crawling** with Playwright (DOM analysis, redirect tracking, screenshots)
- **XGBoost ensemble** fusion with SHAP explainability
- **Active Learning** — uncertain emails flagged for user review
- **Auto-retrain** — model improves after 50 user labels
- **PostgreSQL** — persistent feedback and retraining history
- **Premium dark-mode** React dashboard with three tabs

## Tech Stack

| Component | Technology |
|-----------|-----------|
| Backend | FastAPI (Python) |
| ML Model | DistilBERT + XGBoost Ensemble |
| Database | PostgreSQL |
| Frontend | React + Vite |
| URL Crawling | Playwright |
| Auth | Gmail API + OAuth2 |
