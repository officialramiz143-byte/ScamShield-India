from pydantic import BaseModel, Field


class URLAnalysisRequest(BaseModel):
    url: str = Field(min_length=3, max_length=2048)
