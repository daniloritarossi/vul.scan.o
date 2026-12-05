"""
Confronto di versione della scansione "AI analysis".

Il confronto prendeva TUTTE le cifre: '9.6p1' (la 9.6 di OpenSSH portable)
diventava 9.6.1, "piu' nuova della 9.6", e cercando una falla della 9.6 l'host
che la eseguiva risultava NON vulnerabile. Una versione Debian come
'1:8.2p1-4ubuntu0.13' diventava (1, 8, 2): l'epoch al posto della versione.
E "OpenSSH 8.2p1" scritto nella ricerca perdeva la versione.
"""
import pytest

from osint import extract_local
from scanner import _compare_versions, _norm_version, version_affected


@pytest.mark.parametrize("raw,expected", [
    ("9.6p1", (9, 6)),
    ("6.6.1p1", (6, 6, 1)),
    ("2.4.49", (2, 4, 49)),
    ("1:8.2p1-4ubuntu0.13", (8, 2)),       # epoch e revisione Debian
    ("1.1.1w", (1, 1, 1)),
    ("v3.10.4", (3, 10, 4)),
    ("", None),
    ("n/a", None),
])
def test_version_core(raw, expected):
    assert _norm_version(raw) == expected


@pytest.mark.parametrize("found,target,vulnerable", [
    ("9.6p1", "9.6", True),        # la 9.6 portable E' la 9.6
    ("8.2p1", "9.6", True),
    ("9.9", "9.6", False),
    ("6.6.1p1", "6.6", False),     # 6.6.1 e' davvero successiva alla 6.6
    ("2.4.50", "2.4.49", False),
    ("2.4.49", "2.4.49", True),
])
def test_detected_version_against_query_version(found, target, vulnerable):
    assert _compare_versions(found, target) is vulnerable


def test_ai_range_uses_the_same_core():
    assert version_affected("9.6p1", "<=9.6") is True
    assert version_affected("1:9.6p1-3ubuntu13", "<9.6") is False


@pytest.mark.parametrize("query,version", [
    ("OpenSSH 8.2p1", "8.2p1"),
    ("OpenSSH 9.6", "9.6"),
    ("openssl 1.1.1w", "1.1.1w"),
    ("Apache HTTP Server 2.4.49 path traversal", "2.4.49"),
])
def test_query_keeps_its_version(query, version):
    assert extract_local(query).version == version
