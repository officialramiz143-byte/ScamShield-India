import pytest
from pydantic import ValidationError

from backend.app.services.risk_engine import analyze_submission
from backend.app.schemas.combined_analysis import CombinedAnalysisRequest


def test_combined_text_analysis():
    result = analyze_submission(
        text="Urgent! Share your OTP immediately to verify your account."
    )
    assert result["risk_score"] > 0
    assert result["text_analysis"] is not None
    assert result["url_analysis"] is None


def test_combined_url_analysis():
    result = analyze_submission(url="http://192.168.1.10/login")
    assert result["risk_score"] > 0
    assert result["url_analysis"]["valid"] is True


def test_combined_empty_input_rejected():
    with pytest.raises(ValidationError):
        CombinedAnalysisRequest()
