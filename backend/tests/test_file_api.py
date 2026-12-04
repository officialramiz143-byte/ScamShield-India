import hashlib

from fastapi.testclient import TestClient

from backend.app.main import app
from backend.app.services.file_analyzer import MAX_FILE_SIZE


client = TestClient(app)


def test_valid_pdf_upload():
    content = b"%PDF-1.7\nTest PDF content"

    response = client.post(
        "/api/v1/files/analyze",
        files={"file": ("sample.pdf", content, "application/pdf")},
    )

    assert response.status_code == 200

    result = response.json()
    assert result["filename"] == "sample.pdf"
    assert result["detected_type"] == "pdf"
    assert result["extension_matches"] is True
    assert result["size_bytes"] == len(content)
    assert result["sha256"] == hashlib.sha256(content).hexdigest()


def test_empty_file_is_rejected():
    response = client.post(
        "/api/v1/files/analyze",
        files={"file": ("empty.pdf", b"", "application/pdf")},
    )

    assert response.status_code == 400


def test_unsupported_file_is_rejected():
    response = client.post(
        "/api/v1/files/analyze",
        files={"file": ("unknown.bin", b"random content", "application/octet-stream")},
    )

    assert response.status_code == 415


def test_extension_mismatch_is_reported():
    content = b"%PDF-1.7\nTest PDF content"

    response = client.post(
        "/api/v1/files/analyze",
        files={"file": ("fake.exe", content, "application/pdf")},
    )

    assert response.status_code == 200
    assert response.json()["detected_type"] == "pdf"
    assert response.json()["extension_matches"] is False


def test_file_over_size_limit_is_rejected():
    content = b"%PDF-" + (b"A" * MAX_FILE_SIZE)

    response = client.post(
        "/api/v1/files/analyze",
        files={"file": ("large.pdf", content, "application/pdf")},
    )

    assert response.status_code == 413


def test_missing_file_is_rejected():
    response = client.post("/api/v1/files/analyze")

    assert response.status_code == 422


def test_pdf_upload_returns_pdf_security_analysis():
    from io import BytesIO
    from pypdf import PdfWriter

    buffer = BytesIO()
    writer = PdfWriter()
    writer.add_blank_page(width=612, height=792)
    writer.write(buffer)

    response = client.post(
        "/api/v1/files/analyze",
        files={"file": ("sample.pdf", buffer.getvalue(), "application/pdf")},
    )

    assert response.status_code == 200

    result = response.json()
    assert result["detected_type"] == "pdf"
    assert result["pdf_analysis"]["analysis_status"] == "analyzed"
    assert result["pdf_analysis"]["page_count"] == 1
    assert result["pdf_analysis"]["javascript_detected"] is False
    assert result["pdf_analysis"]["external_links"] == []
