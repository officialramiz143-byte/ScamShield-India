from backend.app.services.text_detector import analyze_text
from backend.app.services.url_features import analyze_url


def analyze_submission(text: str = "", url: str = "") -> dict:
    text_result = analyze_text(text) if text.strip() else None
    url_result = analyze_url(url) if url.strip() else None

    scores = []

    if text_result:
        scores.append(text_result["risk_score"])

    if url_result and url_result["valid"]:
        scores.append(url_result["risk_score"])

    combined_score = max(scores, default=0)

    if combined_score >= 60:
        level = "high"
    elif combined_score >= 20:
        level = "suspicious"
    else:
        level = "low"

    return {
        "risk_score": combined_score,
        "risk_level": level,
        "text_analysis": text_result,
        "url_analysis": url_result,
        "disclaimer": (
            "Risk indicators are not proof of fraud. "
            "A low score does not guarantee safety."
        ),
    }
