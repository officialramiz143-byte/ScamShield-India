from typing import Optional


FILE_SIGNATURES = (
    (b"%PDF-", "pdf"),
    (b"\xff\xd8\xff", "jpeg"),
    (b"\x89PNG\r\n\x1a\n", "png"),
    (b"GIF87a", "gif"),
    (b"GIF89a", "gif"),
    (b"PK\x03\x04", "zip_container"),
    (b"PK\x05\x06", "zip_container"),
    (b"PK\x07\x08", "zip_container"),
    (b"Rar!\x1a\x07\x00", "rar"),
    (b"Rar!\x1a\x07\x01\x00", "rar"),
    (b"7z\xbc\xaf\x27\x1c", "7z"),
    (b"MZ", "windows_executable_candidate"),
    (b"\x7fELF", "elf_binary"),
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "ole_compound"),
)


def identify_file_type(data: bytes) -> Optional[str]:
    """Identify a file using its binary signature, not its filename."""
    if not isinstance(data, bytes) or not data:
        return None

    for signature, file_type in FILE_SIGNATURES:
        if data.startswith(signature):
            return file_type

    return None


def calculate_sha256(data: bytes) -> str:
    """Return the SHA-256 fingerprint of file contents."""
    import hashlib

    return hashlib.sha256(data).hexdigest()


MAX_FILE_SIZE = 10 * 1024 * 1024  # 10 MB


def validate_file_size(size: int) -> bool:
    """Accept only non-empty files up to the configured size limit."""
    return isinstance(size, int) and not isinstance(size, bool) and 0 < size <= MAX_FILE_SIZE


EXTENSION_SIGNATURES = {
    ".pdf": {"pdf"},
    ".jpg": {"jpeg"},
    ".jpeg": {"jpeg"},
    ".png": {"png"},
    ".gif": {"gif"},
    ".doc": {"ole_compound"},
    ".xls": {"ole_compound"},
    ".ppt": {"ole_compound"},
    ".docx": {"zip_container", "docx"},
    ".xlsx": {"zip_container", "xlsx"},
    ".pptx": {"zip_container", "pptx"},
    ".apk": {"zip_container", "apk"},
    ".jar": {"zip_container", "jar"},
    ".zip": {"zip_container", "zip"},
    ".exe": {"windows_executable_candidate"},
    ".rar": {"rar"},
    ".7z": {"7z"},
}


def check_extension_matches(filename: str, detected_type: Optional[str]) -> Optional[bool]:
    """Compare a filename extension with its detected binary signature.

    Returns True for a match, False for a mismatch, or None when
    the extension or file signature is not recognized.
    """
    if not isinstance(filename, str) or not detected_type:
        return None

    safe_name = filename.replace("\\", "/").rsplit("/", 1)[-1]
    extension = "." + safe_name.rsplit(".", 1)[-1].lower() if "." in safe_name else ""

    expected_types = EXTENSION_SIGNATURES.get(extension)
    if expected_types is None:
        return None

    return detected_type in expected_types


MAX_ARCHIVE_ENTRIES = 2000


def identify_zip_container(data: bytes) -> Optional[str]:
    """Identify ZIP-based formats by inspecting archive entry names only."""
    from io import BytesIO
    from zipfile import BadZipFile, LargeZipFile, ZipFile

    if not isinstance(data, bytes) or not data:
        return None

    try:
        with ZipFile(BytesIO(data), "r") as archive:
            entries = archive.infolist()

            if not entries or len(entries) > MAX_ARCHIVE_ENTRIES:
                return None

            names = {
                entry.filename.replace("\\", "/").lstrip("/").lower()
                for entry in entries
                if not entry.is_dir()
            }

            if "androidmanifest.xml" in names:
                return "apk"

            if (
                "[content_types].xml" in names
                and "word/document.xml" in names
            ):
                return "docx"

            if (
                "[content_types].xml" in names
                and "xl/workbook.xml" in names
            ):
                return "xlsx"

            if (
                "[content_types].xml" in names
                and "ppt/presentation.xml" in names
            ):
                return "pptx"

            if "meta-inf/manifest.mf" in names:
                return "jar"

            return "zip"

    except (BadZipFile, LargeZipFile, OSError, ValueError):
        return None


def inspect_pdf(data: bytes) -> dict:
    """Inspect PDF structure without executing scripts or opening links."""
    from io import BytesIO

    from pypdf import PdfReader

    result = {
        "analysis_status": "unreadable",
        "page_count": None,
        "encrypted": False,
        "javascript_detected": False,
        "embedded_files_detected": False,
        "external_links": [],
        "metadata": {},
        "indicators": [],
    }

    if not isinstance(data, bytes) or not data.startswith(b"%PDF-"):
        result["indicators"].append("invalid_pdf_signature")
        return result

    try:
        reader = PdfReader(BytesIO(data), strict=False)

        if reader.is_encrypted:
            result["encrypted"] = True
            result["analysis_status"] = "encrypted"
            result["indicators"].append("encrypted_pdf")
            return result

        root = reader.trailer.get("/Root")
        root = root.get_object() if root is not None else {}

        names = root.get("/Names")
        names = names.get_object() if names is not None else {}

        if names.get("/JavaScript") is not None:
            result["javascript_detected"] = True

        if names.get("/EmbeddedFiles") is not None:
            result["embedded_files_detected"] = True
            result["indicators"].append("embedded_files_present")

        def inspect_action(action):
            if action is None:
                return

            try:
                action = action.get_object()

                if not hasattr(action, "get"):
                    return

                if action.get("/S") == "/JavaScript":
                    result["javascript_detected"] = True

                if action.get("/S") == "/URI":
                    uri = action.get("/URI")
                    if uri is not None and len(result["external_links"]) < 50:
                        result["external_links"].append(str(uri)[:2048])
            except Exception:
                result["indicators"].append("unreadable_pdf_action")

        inspect_action(root.get("/OpenAction"))

        if root.get("/AA") is not None:
            result["indicators"].append("additional_document_actions_present")

        result["page_count"] = len(reader.pages)

        for page in reader.pages[:100]:
            annotations = page.get("/Annots") or []

            for annotation in annotations:
                annotation = annotation.get_object()

                if annotation.get("/Subtype") == "/Link":
                    inspect_action(annotation.get("/A"))

                if annotation.get("/AA") is not None:
                    result["indicators"].append(
                        "additional_annotation_actions_present"
                    )

        if result["javascript_detected"]:
            result["indicators"].append("javascript_present")

        if result["external_links"]:
            result["indicators"].append("external_links_present")

        metadata = reader.metadata

        if metadata:
            for key in ("/Title", "/Author", "/Creator", "/Producer"):
                value = metadata.get(key)
                if value:
                    result["metadata"][key.lstrip("/").lower()] = str(value)[:200]

        result["analysis_status"] = "analyzed"

    except Exception:
        result["indicators"].append("pdf_parse_error")

    return result
