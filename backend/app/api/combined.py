from fastapi import APIRouter
from backend.app.schemas.combined_analysis import CombinedAnalysisRequest
from backend.app.services.risk_engine import analyze_submission

router = APIRouter(prefix="/api/v1/analyze", tags=["Combined Analysis"])


@router.post("/combined")
def analyze_combined(request: CombinedAnalysisRequest):
    return analyze_submission(request.text, request.url)
