"""
Ultima scansione persistente in dashboard (/api/scan/last).

Tornando da /findings la dashboard perdeva il risultato e la mappa tornava
alla demo. Le scansioni sono gia' nel registro (scans + scan_results): ora si
rileggono, filtrate sul cono di visibilita'. Nessun test qui scrive nel DB:
il registro e' simulato.
"""
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

import app as app_module
import auth
import db


def _scan(**over):
    base = {
        "id": 158, "created_at": "2026-12-05T19:14:40+00:00", "final_ts": "2026-12-05T19:15:31+00:00",
        "description": "OpenSSH 9.6", "product": "openssh", "matched_alias": "openssh",
        "source": "local", "affected_version": None, "affected_source": "input",
        "actor_name": "qa_admin",
        "results": [
            {"ip": "10.0.0.1", "product_found": True, "detected_version": "9.6p1",
             "vuln_match": "VULNERABILE", "cve_count": 152, "cve_ids": ["CVE-2024-6387"],
             "method": "auth-ssh", "checked": True, "raw_evidence": "ii openssh-client 1:9.6p1",
             "dependencies": ["libssl3t64", "zlib1g"], "dep_edges": [["libssl3t64", "zlib1g"]]},
            {"ip": "10.0.0.2", "product_found": True, "detected_version": "9.9",
             "vuln_match": "NON VULNERABILE", "cve_count": 152, "method": "banner-grab",
             "checked": True, "raw_evidence": ":22 SSH-2.0-OpenSSH_9.9",
             "dependencies": ["libssl3t64", "libsystemd0"], "dep_edges": [["zlib1g", "libssl3t64"]]},
            # Righe salvate prima del campo 'checked': si deduce dalle evidenze.
            {"ip": "bad.invalid", "product_found": False, "vuln_match": "INCERTO", "method": "auth-ssh",
             "checked": None, "raw_evidence": "SSH errore: [Errno -2] Name or service not known"},
            {"ip": "quiet.example", "product_found": False, "vuln_match": "NON VULNERABILE",
             "method": "banner-grab", "checked": None,
             "raw_evidence": "Nessuna porta target raggiungibile / nessun banner."},
            {"ip": "web.example", "product_found": False, "vuln_match": "NON VULNERABILE",
             "method": "banner-grab", "checked": None, "raw_evidence": ":80 HTTP/1.1 200 OK Server: nginx"},
        ],
    }
    base.update(over)
    return base


@pytest.fixture
def as_user():
    """Client autenticato come utente fittizio del ruolo indicato."""
    made = []

    def _make(role="admin", uid=7):
        user = auth.CurrentUser(id=uid, username=f"u{uid}", role=role)
        app_module.app.dependency_overrides[auth.get_current_user] = lambda: user
        made.append(1)
        return TestClient(app_module.app)
    yield _make
    app_module.app.dependency_overrides.pop(auth.get_current_user, None)


def test_last_scan_is_restored_with_hosts_and_libraries(as_user, monkeypatch):
    seen = {}
    monkeypatch.setattr(db, "fetch_last_scan", lambda actor_id: seen.setdefault("actor", actor_id) and _scan())
    body = as_user(uid=7).get("/api/scan/last").json()
    assert seen["actor"] == 7, "deve leggere SOLO le scansioni dell'utente corrente"
    assert body["user"] == 7
    assert body["scan"] == {"id": 158, "at": "2026-12-05T19:14:40+00:00", "query": "OpenSSH 9.6"}
    # La versione della ricerca si rilegge dal testo (scans.version e' quella di sintesi).
    assert body["target"]["product"] == "openssh" and body["target"]["version"] == "9.6"
    assert body["advisory"] is None
    assert body["target"]["deps"] == ["libssl3t64", "libsystemd0", "zlib1g"]
    assert body["target"]["edges"] == [["libssl3t64", "zlib1g"]]      # deduplicato, non orientato
    assert body["target"]["deps_assets"] == 2
    checked = {r["ip"]: r["checked"] for r in body["results"]}
    assert checked == {"10.0.0.1": True, "10.0.0.2": True, "bad.invalid": False,
                       "quiet.example": False, "web.example": True}


def test_ai_range_is_returned_when_the_query_had_no_version(as_user, monkeypatch):
    monkeypatch.setattr(db, "fetch_last_scan", lambda actor_id: _scan(
        description="openssh", affected_source="ai", affected_version="all"))
    body = as_user().get("/api/scan/last").json()
    assert body["target"]["version"] is None and body["advisory"] == "all"


def test_scoped_role_sees_only_its_cone(as_user, monkeypatch):
    monkeypatch.setattr(db, "fetch_last_scan", lambda actor_id: _scan())
    monkeypatch.setattr(app_module, "visible_asset_ips", lambda user: {"10.0.0.1"})
    body = as_user(role="editor").get("/api/scan/last").json()
    assert [r["ip"] for r in body["results"]] == ["10.0.0.1"]
    assert body["target"]["deps"] == ["libssl3t64", "zlib1g"]


def test_no_scan_and_db_down(as_user, monkeypatch):
    c = as_user()
    monkeypatch.setattr(db, "fetch_last_scan", lambda actor_id: {})
    assert c.get("/api/scan/last").json() == {"scan": None, "user": 7}
    monkeypatch.setattr(db, "fetch_last_scan", lambda actor_id: None)
    assert c.get("/api/scan/last").status_code == 503


def test_anonymous_is_refused():
    assert TestClient(app_module.app).get("/api/scan/last").status_code == 401


def test_result_row_carries_the_restore_fields():
    row = db._result_row(5, {"ip": "h", "checked": False, "dependencies": ["a"], "dep_edges": [["a", "b"]]})
    assert row["scan_id"] == 5 and row["checked"] is False
    assert row["dependencies"] == ["a"] and row["dep_edges"] == [["a", "b"]]


def test_persist_falls_back_when_the_columns_are_missing(monkeypatch):
    """Un DB che non ha rilanciato lo schema: l'esito si salva comunque."""
    inserted = []

    class _Table:
        def insert(self, row):
            self.row = row
            return self

        def execute(self):
            if "checked" in self.row:
                raise RuntimeError("column scan_results.checked does not exist")
            inserted.append(self.row)

    class _Client:
        def table(self, name):
            return _Table()

    monkeypatch.setattr(db, "_get_client", lambda: _Client())
    db.persist_result(9, {"ip": "h", "vuln_match": "INCERTO", "checked": True, "dependencies": ["a"]})
    assert len(inserted) == 1
    assert not set(db._RESULT_RESTORE_FIELDS) & set(inserted[0])
    assert inserted[0]["ip"] == "h"


def test_stream_and_dashboard_wiring():
    root = Path(__file__).parent.parent
    app_src = (root / "app.py").read_text(encoding="utf-8")
    assert '"scan_id": scan_id' in app_src
    src = (root / "templates" / "index.html").read_text(encoding="utf-8")
    assert "restoreLastScan();" in src and 'id="scanClear"' in src
    # La demo mostra anche gli host, come la mappa vera.
    assert "hosts, demo: true" in src
