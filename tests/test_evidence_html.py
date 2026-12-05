"""
Report di evidenza in formato HTML (stampabile -> PDF).

Nessun test lo generava, e una riga di evidence.to_html usava una sintassi
valida solo da Python 3.12: su Python 3.11 (Debian 12) il modulo non
compilava e l'applicazione non partiva affatto.
"""
import re
from pathlib import Path

import pytest

import evidence


def test_evidence_html_renders_for_the_auditor(role_clients):
    r = role_clients["auditor"].get("/api/audit/evidence", params={"format": "html"})
    assert r.status_code == 200, r.text[:200]
    assert r.headers["content-type"].startswith("text/html")
    html = r.text
    assert "<table" in html and "</table>" in html
    # Colonna "coda testimoniata": ogni catena dice yes oppure no, e il "no"
    # resta evidenziato come avviso.
    cells = re.findall(r"<td>(yes|<span class='warn'>no</span>)</td>", html)
    assert cells, "colonna della coda testimoniata assente"


def test_tail_not_witnessed_is_flagged_as_warning():
    assert evidence._WITNESS_NO == "<span class='warn'>no</span>"


def _quote(tok_string: str) -> str:
    """Carattere di virgolette di un token stringa ('rb"..."' -> '"')."""
    body = tok_string.lstrip("rRbBuUfF")
    return body[:3] if body[:3] in ('"""', "'''") else body[:1]


def test_no_fstring_reuses_its_own_quotes():
    """
    Python 3.11 e' il minimo dichiarato: una f-string che contiene una stringa
    con le sue stesse virgolette compila solo da 3.12 (PEP 701). Su 3.14
    ast.parse(feature_version=(3, 11)) non lo rileva, il tokenizer si'.
    """
    tokenize = pytest.importorskip("tokenize")
    if not hasattr(tokenize, "FSTRING_START"):
        pytest.skip("tokenizer senza token f-string (Python < 3.12)")
    root = Path(__file__).parent.parent
    offenders = []
    for f in sorted(root.glob("*.py")):
        stack = []
        with open(f, encoding="utf-8") as fh:
            for tok in tokenize.generate_tokens(fh.readline):
                if tok.type == tokenize.FSTRING_START:
                    q = _quote(tok.string)
                    if stack and q == stack[-1]:
                        offenders.append(f"{f.name}:{tok.start[0]}")
                    stack.append(q)
                elif tok.type == tokenize.FSTRING_END:
                    stack.pop()
                elif tok.type == tokenize.STRING and stack and _quote(tok.string) == stack[-1]:
                    offenders.append(f"{f.name}:{tok.start[0]}")
    assert not offenders, f"sintassi solo 3.12+: {offenders}"
