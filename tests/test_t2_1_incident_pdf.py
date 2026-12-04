"""T2.1 tests: GET /api/incidents/<id>/pdf returns valid ReportLab PDF with incident ID and SHA-256 hash."""

from __future__ import annotations

from backend.app import create_app


def test_t2_1_incident_pdf_endpoint_returns_pdf_with_id_and_hash():
    app = create_app()
    client = app.test_client()

    sha_hash = "b" * 64
    inc_resp = client.post(
        "/api/incidents",
        json={
            "incident_id": "INC-PDF-TEST-01",
            "severity": "critical",
            "confidence": 0.92,
            "affected_endpoints": ["WIN-PDF-01"],
            "evidence_ref": {"sha256_integrity_hash": sha_hash},
            "investigation_summary": {"attack_chain_summary": "Crypto burst PDF test"},
        },
    )
    assert inc_resp.status_code == 201

    pdf_resp = client.get("/api/incidents/INC-PDF-TEST-01/pdf")
    assert pdf_resp.status_code == 200
    assert pdf_resp.mimetype == "application/pdf"
    body = pdf_resp.data
    assert body.startswith(b"%PDF-")

    # ReportLab embeds text streams; verify incident ID & SHA-256 hash are present
    # Note: ReportLab with default compress=1 compresses streams unless uncompressed or extracted;
    # decompress flate streams or check raw bytes/pypdf-like zlib inflation.
    import base64, re, zlib
    raw_text = body.decode("latin-1", errors="ignore")
    for m in re.finditer(rb"stream\r?\n(.*?)\r?\n?endstream", body, re.DOTALL):
        chunk = m.group(1).strip()
        try:
            decoded = base64.a85decode(chunk, adobe=True)
            raw_text += zlib.decompress(decoded).decode("latin-1", errors="ignore")
        except Exception:
            try:
                raw_text += zlib.decompress(chunk).decode("latin-1", errors="ignore")
            except Exception:
                pass
    assert "INC-PDF-TEST-01" in raw_text
    assert sha_hash in raw_text

    assert client.get("/api/incidents/INC-DOES-NOT-EXIST/pdf").status_code == 404
