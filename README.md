# ScamShield India

**Pause before you trust. Check before you click.**

[![Live Demo](https://img.shields.io/badge/Live-Demo-16a085)](https://scamshield-india-6cek.onrender.com/)
[![API Documentation](https://img.shields.io/badge/API-Swagger-85c1e9)](https://scamshield-india-api.onrender.com/docs)
[![Python](https://img.shields.io/badge/Python-3.14-blue)](https://www.python.org/)
[![React](https://img.shields.io/badge/Frontend-React-61dafb)](https://react.dev/)

ScamShield India is an educational scam-awareness application that analyzes suspicious messages, URLs, and PDF files to identify potential scam and security indicators.

It provides explainable findings and risk assessments to help users make more informed digital-safety decisions.

## Live Application

- **Website:** https://scamshield-india-6cek.onrender.com/
- **Backend API:** https://scamshield-india-api.onrender.com/
- **Interactive API Documentation:** https://scamshield-india-api.onrender.com/docs

## Features

### Message Analysis
- Detects suspicious message patterns.
- Identifies financial pressure and urgency-related indicators.
- Highlights potentially misleading or unrealistic offers.
- Provides explainable findings and risk scores.

### URL Analysis
- Inspects URL structure for suspicious patterns.
- Identifies IP-based URLs and insecure HTTP connections.
- Detects suspicious paths and security-related keywords.
- Highlights potentially risky URL characteristics.

### Combined Analysis
- Analyzes message content and submitted URLs together.
- Combines detected indicators into an overall assessment.

### PDF Security Inspection
- Supports PDF file uploads up to 10 MB.
- Identifies file type and extension mismatches.
- Generates SHA-256 file fingerprints.
- Inspects PDF metadata and page information.
- Checks for encryption, JavaScript, embedded files, and external links.

### Explainable Risk Assessment
- Provides indicator-based risk scores.
- Displays detected warning signs.
- Helps users understand why an assessment was generated.

## Technology Stack

**Backend**
- Python
- FastAPI
- Pydantic
- Pytest

**Frontend**
- React
- Vite
- JavaScript
- CSS

**File Analysis**
- PyPDF

**Deployment**
- Render
- GitHub

## Project Structure

```text
ScamShield-India/
├── backend/
│   ├── app/
│   │   ├── api/
│   │   │   ├── combined.py
│   │   │   ├── files.py
│   │   │   ├── text.py
│   │   │   └── urls.py
│   │   ├── db/
│   │   ├── schemas/
│   │   ├── security/
│   │   ├── services/
│   │   │   ├── file_analyzer.py
│   │   │   ├── risk_engine.py
│   │   │   ├── text_detector.py
│   │   │   └── url_features.py
│   │   └── main.py
│   ├── ml/
│   │   ├── datasets/
│   │   ├── models/
│   │   ├── artifacts/
│   │   ├── reports/
│   │   ├── generate_dataset.py
│   │   └── validate_dataset.py
│   └── tests/
│       ├── benchmark_metrics.py
│       ├── test_combined_analysis.py
│       ├── test_file_analyzer.py
│       ├── test_file_api.py
│       ├── test_text_detector.py
│       ├── test_url_features.py
│       └── test_validation_benchmark.py
├── frontend/
│   ├── public/
│   └── src/
│       ├── assets/
│       ├── App.jsx
│       ├── App.css
│       ├── index.css
│       └── main.jsx
├── requirements.txt
└── README.md
```

## Local Installation

### 1. Clone the repository

```bash
git clone https://github.com/officialramiz143-byte/ScamShield-India.git

cd ScamShield-India
```

### 2. Set up the Python environment

```bash
python -m venv .venv

source .venv/bin/activate
```

### 3. Install backend dependencies

```bash
pip install -r requirements.txt
```

### 4. Start the backend

```bash
uvicorn backend.app.main:app --reload
```

Backend runs at:

`http://127.0.0.1:8000`

API documentation:

`http://127.0.0.1:8000/docs`

### 5. Start the frontend

Open another terminal:

```bash
cd frontend

npm install

npm run dev
```

Frontend runs at:

`http://localhost:5173`

## Running Tests

From the project root, with the virtual environment activated:

```bash
PYTHONPATH="$PWD" pytest -q
```

## Dataset and Benchmark

The project includes manually authored synthetic examples divided into development and holdout partitions.

These examples are intended for development and testing. They are not verified real-world fraud reports.

Validate the dataset:

```bash
PYTHONPATH="$PWD" python backend/ml/validate_dataset.py
```

Run the synthetic benchmark:

```bash
PYTHONPATH="$PWD" python backend/tests/benchmark_metrics.py
```

Synthetic benchmark results should not be interpreted as real-world scam-detection accuracy.

## Important Limitations

- Detection is based on heuristic indicators, not a definitive fraud verdict.
- A suspicious indicator does not prove malicious activity.
- Legitimate messages and URLs may trigger warnings.
- Some scams may not be detected.
- PDF inspection is static analysis, not a full antivirus or malware scan.
- Encrypted or unsupported PDF content may limit inspection.
- Do not submit passwords, OTPs, banking credentials, or sensitive personal information.

**ScamShield India is an educational decision-support tool. It does not guarantee protection against scams or cyber threats.**

## Project Status

**Beta · 0.1 — MVP deployed**

Under active development.

## Author

**Ramiz Raza**

GitHub: https://github.com/officialramiz143-byte

Repository: https://github.com/officialramiz143-byte/ScamShield-India
