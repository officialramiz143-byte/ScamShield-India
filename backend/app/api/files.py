from fastapi import APIRouter, File, HTTPException, UploadFile

from backend.app.services.file_analyzer import (
    MAX_FILE_SIZE,
    calculate_sha256,
    check_extension_matches,
    identify_file_type,
    identify_zip_container,
    inspect_pdf,
)

router = APIRouter(prefix="/api/v1/files", tags=["File Analysis"])


@router.post("/analyze")
async def analyze_file(file: UploadFile = File(...)):
    data = bytearray()

    try:
        while True:
            chunk = await file.read(1024 * 1024)

            if not chunk:
                break

            data.extend(chunk)

            if len(data) > MAX_FILE_SIZE:
                raise HTTPException(
                    status_code=413,
                    detail="File exceeds the 10 MB size limit.",
                )

        if not data:
            raise HTTPException(
                status_code=400,
                detail="Empty files are not allowed.",
            )

        content = bytes(data)
        detected_type = identify_file_type(content)

        if detected_type is None:
            raise HTTPException(
                status_code=415,
                detail="Unsupported or unrecognized file signature.",
            )

        if detected_type == "zip_container":
            detected_type = identify_zip_container(content) or "zip_container"

        extension_match = check_extension_matches(
            file.filename or "",
            detected_type,
        )

        result = {
            "filename": file.filename,
            "size_bytes": len(content),
            "detected_type": detected_type,
            "extension_matches": extension_match,
            "sha256": calculate_sha256(content),
            "status": "File received and inspected; no malware verdict performed.",
        }

        if detected_type == "pdf":
            result["pdf_analysis"] = inspect_pdf(content)

        return result

    finally:
        await file.close()
