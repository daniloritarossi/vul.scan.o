"""
Riconoscimento del formato dei report importati.

Un report JSONL con una sola riga (nuclei o trufflehog con un unico risultato)
e' JSON valido come oggetto singolo: prima arrivava al riconoscimento come
dict e veniva rifiutato come "formato non riconosciuto".
"""
import json

import pytest

from ingest import detect_tool, ingest_report

NUCLEI_ROW = {"template-id": "exposed-panel", "host": "http://h.test",
              "matched-at": "http://h.test/admin",
              "info": {"name": "Exposed panel", "severity": "medium"}}
TRUFFLEHOG_ROW = {"DetectorName": "AWS", "Verified": False,
                  "SourceMetadata": {"Data": {"Filesystem": {"file": "a.env", "line": 2}}}}


@pytest.mark.parametrize("row,tool", [(NUCLEI_ROW, "nuclei"), (TRUFFLEHOG_ROW, "trufflehog")])
def test_single_line_jsonl_is_recognised(row, tool):
    detected, findings = ingest_report(json.dumps(row))
    assert detected == tool
    assert len(findings) == 1


@pytest.mark.parametrize("row,tool", [(NUCLEI_ROW, "nuclei"), (TRUFFLEHOG_ROW, "trufflehog")])
def test_multi_line_jsonl_still_works(row, tool):
    raw = "\n".join(json.dumps(row) for _ in range(3))
    detected, findings = ingest_report(raw)
    assert detected == tool and len(findings) == 3


def test_document_formats_unchanged():
    assert detect_tool({"SchemaVersion": 2, "Results": []}) == "trivy"
    assert detect_tool({"matches": []}) == "grype"
    assert detect_tool({"results": []}) == "semgrep"


def test_unknown_single_object_is_still_refused():
    with pytest.raises(Exception, match="non riconosciuto"):
        ingest_report(json.dumps({"hello": "world"}))
