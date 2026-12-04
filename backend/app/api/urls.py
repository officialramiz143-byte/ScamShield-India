from fastapi import APIRouter
from backend.app.schemas.url_analysis import URLAnalysisRequest
from backend.app.services.url_features import analyze_url

router = APIRouter(prefix="/api/v1/analyze", tags=["URL Analysis"])


@router.post("/url")
def analyze_submitted_url(request: URLAnalysisRequest):
    return analyze_url(request.url)
