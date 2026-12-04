from pydantic import BaseModel, Field


class TextAnalysisRequest(BaseModel):
    text: str = Field(min_length=5, max_length=10000)


class TextAnalysisResponse(BaseModel):
    risk_score: int
    risk_level: str
    findings: list[dict]
    disclaimer: str
