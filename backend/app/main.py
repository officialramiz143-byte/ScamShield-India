import os
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

app = FastAPI(
    title="ScamShield India API",
    description="AI-assisted scam and phishing risk analysis",
    version="0.1.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=os.getenv("CORS_ORIGINS", "http://localhost:5173").split(","),
    allow_credentials=False,
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type"],
)


@app.get("/")
def root():
    return {
        "project": "ScamShield India",
        "status": "running",
        "message": "Scam awareness and risk analysis API",
    }


@app.get("/health")
def health():
    return {"status": "healthy"}

from backend.app.api.text import router as text_router

app.include_router(text_router)

from backend.app.api.urls import router as url_router

app.include_router(url_router)

from backend.app.api.combined import router as combined_router

app.include_router(combined_router)
from backend.app.api.files import router as files_router

app.include_router(files_router)
