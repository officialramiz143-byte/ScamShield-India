import pytest

from backend.app.services.file_analyzer import (
    check_extension_matches,
    identify_file_type,
)


@pytest.mark.parametrize(
    "data, expected",
    [
        (b"%PDF-1.7 test", "pdf"),
        (b"\xff\xd8\xff\xe0test", "jpeg"),
        (b"\x89PNG\r\n\x1a\ntest", "png"),
        (b"GIF87atest", "gif"),
        (b"GIF89atest", "gif"),
        (b"PK\x03\x04test", "zip_container"),
        (b"Rar!\x1a\x07\x00test", "rar"),
        (b"7z\xbc\xaf\x27\x1ctest", "7z"),
        (b"MZtest", "windows_executable_candidate"),
        (b"\x7fELFtest", "elf_binary"),
        (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1test", "ole_compound"),
    ],
)
def test_identifies_supported_file_signatures(data, expected):
    assert identify_file_type(data) == expected


@pytest.mark.parametrize("data", [b"", b"hello world", b"\x00\x01\x02", None])
def test_unknown_or_empty_data_returns_none(data):
    assert identify_file_type(data) is None


def test_calculates_known_sha256_hash():
    from backend.app.services.file_analyzer import calculate_sha256

    assert calculate_sha256(b"abc") == (
        "ba7816bf8f01cfea414140de5dae2223"
        "b00361a396177a9cb410ff61f20015ad"
    )


def test_calculates_sha256_for_empty_file():
    from backend.app.services.file_analyzer import calculate_sha256

    assert calculate_sha256(b"") == (
        "e3b0c44298fc1c149afbf4c8996fb924"
        "27ae41e4649b934ca495991b7852b855"
    )


def test_accepts_normal_file_size():
    from backend.app.services.file_analyzer import validate_file_size

    assert validate_file_size(1024) is True


def test_accepts_exact_maximum_file_size():
    from backend.app.services.file_analyzer import MAX_FILE_SIZE, validate_file_size

    assert validate_file_size(MAX_FILE_SIZE) is True


def test_rejects_oversized_file():
    from backend.app.services.file_analyzer import MAX_FILE_SIZE, validate_file_size

    assert validate_file_size(MAX_FILE_SIZE + 1) is False


def test_rejects_empty_file():
    from backend.app.services.file_analyzer import validate_file_size

    assert validate_file_size(0) is False


def test_rejects_negative_file_size():
    from backend.app.services.file_analyzer import validate_file_size

    assert validate_file_size(-1) is False


def test_rejects_boolean_file_size():
    from backend.app.services.file_analyzer import validate_file_size

    assert validate_file_size(True) is False


def test_pdf_extension_matches_pdf_signature():
    from backend.app.services.file_analyzer import check_extension_matches

    assert check_extension_matches("invoice.pdf", "pdf") is True


def test_jpg_extension_matches_jpeg_signature():
    from backend.app.services.file_analyzer import check_extension_matches

    assert check_extension_matches("photo.jpg", "jpeg") is True


def test_docx_extension_matches_zip_container():
    from backend.app.services.file_analyzer import check_extension_matches

    assert check_extension_matches("document.docx", "zip_container") is True


def test_exe_extension_matches_executable_signature():
    from backend.app.services.file_analyzer import check_extension_matches

    assert check_extension_matches(
        "program.exe", "windows_executable_candidate"
    ) is True


def test_mismatched_pdf_and_exe_are_detected():
    from backend.app.services.file_analyzer import check_extension_matches

    assert check_extension_matches(
        "invoice.pdf", "windows_executable_candidate"
    ) is False


def test_unknown_extension_returns_none():
    from backend.app.services.file_analyzer import check_extension_matches

    assert check_extension_matches("notes.txt", "pdf") is None


def test_missing_signature_returns_none():
    from backend.app.services.file_analyzer import check_extension_matches

    assert check_extension_matches("invoice.pdf", None) is None


def test_filename_path_is_handled_safely():
    from backend.app.services.file_analyzer import check_extension_matches

    assert check_extension_matches(
        "../../uploads/invoice.pdf", "pdf"
    ) is True


def test_identifies_docx_container():
    from io import BytesIO
    from zipfile import ZIP_DEFLATED, ZipFile

    from backend.app.services.file_analyzer import identify_zip_container

    buffer = BytesIO()
    with ZipFile(buffer, "w", ZIP_DEFLATED) as archive:
        archive.writestr("[Content_Types].xml", "<Types/>")
        archive.writestr("word/document.xml", "<document/>")

    assert identify_zip_container(buffer.getvalue()) == "docx"


def test_identifies_apk_container():
    from io import BytesIO
    from zipfile import ZipFile

    from backend.app.services.file_analyzer import identify_zip_container

    buffer = BytesIO()
    with ZipFile(buffer, "w") as archive:
        archive.writestr("AndroidManifest.xml", b"\x03\x00\x08\x00")

    assert identify_zip_container(buffer.getvalue()) == "apk"


def test_identifies_ordinary_zip_container():
    from io import BytesIO
    from zipfile import ZipFile

    from backend.app.services.file_analyzer import identify_zip_container

    buffer = BytesIO()
    with ZipFile(buffer, "w") as archive:
        archive.writestr("notes.txt", "Hello")

    assert identify_zip_container(buffer.getvalue()) == "zip"


def test_rejects_invalid_zip_container():
    from backend.app.services.file_analyzer import identify_zip_container

    assert identify_zip_container(b"not a zip file") is None
def test_docx_extension_matches_detected_docx():
    assert check_extension_matches("document.docx", "docx") is True


def test_xlsx_extension_matches_detected_xlsx():
    assert check_extension_matches("spreadsheet.xlsx", "xlsx") is True


def test_pptx_extension_matches_detected_pptx():
    assert check_extension_matches("presentation.pptx", "pptx") is True


def test_apk_extension_matches_detected_apk():
    assert check_extension_matches("application.apk", "apk") is True


def test_jar_extension_matches_detected_jar():
    assert check_extension_matches("application.jar", "jar") is True


def test_inspects_clean_pdf():
    from io import BytesIO
    from pypdf import PdfWriter
    from backend.app.services.file_analyzer import inspect_pdf

    buffer = BytesIO()
    writer = PdfWriter()
    writer.add_blank_page(width=612, height=792)
    writer.write(buffer)

    result = inspect_pdf(buffer.getvalue())

    assert result["analysis_status"] == "analyzed"
    assert result["page_count"] == 1
    assert result["javascript_detected"] is False
    assert result["external_links"] == []


def test_detects_pdf_javascript():
    from io import BytesIO
    from pypdf import PdfWriter
    from pypdf.actions import JavaScript
    from backend.app.services.file_analyzer import inspect_pdf

    buffer = BytesIO()
    writer = PdfWriter()
    writer.add_blank_page(width=612, height=792)
    writer.add_open_action(JavaScript("app.alert('test');"))
    writer.write(buffer)

    result = inspect_pdf(buffer.getvalue())

    assert result["analysis_status"] == "analyzed"
    assert result["javascript_detected"] is True
    assert "javascript_present" in result["indicators"]


def test_identifies_encrypted_pdf():
    from io import BytesIO
    from pypdf import PdfWriter
    from backend.app.services.file_analyzer import inspect_pdf

    buffer = BytesIO()
    writer = PdfWriter()
    writer.add_blank_page(width=612, height=792)
    writer.encrypt("test-password")
    writer.write(buffer)

    result = inspect_pdf(buffer.getvalue())

    assert result["analysis_status"] == "encrypted"
    assert result["encrypted"] is True


def test_rejects_invalid_pdf_signature():
    from backend.app.services.file_analyzer import inspect_pdf

    result = inspect_pdf(b"not a PDF")

    assert result["analysis_status"] == "unreadable"
    assert "invalid_pdf_signature" in result["indicators"]
