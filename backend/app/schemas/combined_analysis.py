from pydantic import BaseModel, Field, model_validator


class CombinedAnalysisRequest(BaseModel):
    text: str = Field(default="", max_length=10000)
    url: str = Field(default="", max_length=2048)

    @model_validator(mode="after")
    def require_text_or_url(self):
        if not self.text.strip() and not self.url.strip():
            raise ValueError("Provide a message, URL, or both.")
        return self
