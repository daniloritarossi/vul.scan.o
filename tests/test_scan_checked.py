"""
Esito per host della scansione "AI analysis": il campo 'checked'.

"Prodotto non trovato" aveva due significati che la dashboard non poteva
distinguere: l'host ha risposto e il prodotto non c'e', oppure l'host non si e'
potuto verificare affatto (connessione rifiutata, nome che non risolve, nessun
banner). Il secondo non e' un'assenza: ora il risultato lo dice esplicitamente.
"""
from pathlib import Path

import scanner
from assets import Asset
from osint import TargetInfo


def _target(product="apache", version=None):
    return TargetInfo(product=product, version=version, matched_alias=product, source="local")


def test_banner_found_means_checked(monkeypatch):
    monkeypatch.setattr(scanner, "_grab_banner",
                        lambda ip, port: "HTTP/1.1 200 OK\r\nServer: Apache/2.4.7 (Ubuntu)")
    r = scanner._scan_noauth(Asset(ip="198.51.100.7"), _target())
    assert r.product_found and r.checked
    assert r.to_dict()["checked"] is True


def test_banner_without_the_product_is_checked_and_absent(monkeypatch):
    monkeypatch.setattr(scanner, "_grab_banner", lambda ip, port: "HTTP/1.1 200 OK\r\nServer: nginx")
    r = scanner._scan_noauth(Asset(ip="198.51.100.7"), _target())
    assert not r.product_found and r.checked


def test_no_banner_at_all_is_not_checked(monkeypatch):
    monkeypatch.setattr(scanner, "_grab_banner", lambda ip, port: "")
    r = scanner._scan_noauth(Asset(ip="198.51.100.7"), _target())
    assert not r.product_found and r.checked is False
    assert r.to_dict()["checked"] is False


def test_ssh_failure_is_not_checked(monkeypatch):
    import paramiko

    def boom(*a, **k):
        raise OSError("Unable to connect to port 22")
    monkeypatch.setattr(paramiko.SSHClient, "connect", boom)
    monkeypatch.setattr(scanner, "decrypt_password", lambda p: p)
    asset = Asset(ip="198.51.100.8", username="admin", password="ENC:x", os_type="linux")
    r = scanner._scan_auth_real(asset, _target("openssh"))
    assert not r.product_found and r.checked is False and r.vuln_match == "INCERTO"


def test_dashboard_uses_checked_and_escapes_graph_text():
    src = (Path(__file__).parent.parent / "templates" / "index.html").read_text(encoding="utf-8")
    assert "checked: r.checked !== false" in src
    # Riepilogo a fine scansione e host come nodi della mappa del prodotto.
    assert 'id="scanSummary"' in src and "function renderScanSummary()" in src
    assert "kind: 'host'" in src
    # Testo del prodotto e dei pacchetti nel grafo: mai HTML grezzo.
    assert "${escHtml(t.product)}</b>" in src
    assert 'data-pkg="${n.pkg}"' not in src and 'data-pkg="${escHtml(n.pkg)}"' in src
