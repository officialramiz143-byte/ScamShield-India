from fastapi import APIRouter
from backend.app.schemas.analysis import TextAnalysisRequest
from backend.app.services.text_detector import analyze_text

router = APIRouter(prefix="/api/v1/analyze", tags=["Text Analysis"])


@router.post("/text")
def analyze_message(request: TextAnalysisRequest):
    return analyze_text(request.text)
