"""Rapports JSON, Markdown et HTML, avec une bannière piégée."""
import json
from datetime import datetime, timezone

import pytest

from netscanner.models import PortResult, ScanResult
from netscanner.report import choisir_format, to_html, to_json, to_markdown, write_report

PIEGE = "<script>alert('xss')</script>"


@pytest.fixture
def scan():
    return ScanResult(
        target="labo",
        ip="192.168.56.101",
        started_at=datetime(2026, 1, 1, tzinfo=timezone.utc),
        duration=1.5,
        arguments={},
        tool_version="0.1.0",
        ports=[
            PortResult(24, "closed"),
            PortResult(9999, "open", "unknown", PIEGE + " a|b", {"title": PIEGE}),
        ],
    )


def test_html_echappe_les_bannieres(scan):
    page = to_html(scan)
    assert "<script>" not in page        # la balise n'est pas exécutable...
    assert "&lt;script&gt;" in page      # ... mais elle reste lisible


def test_markdown_echappe_les_bannieres(scan):
    texte = to_markdown(scan)
    assert "<script>" not in texte
    assert "a\\|b" in texte              # un | non échappé casserait le tableau


def test_markdown_ne_liste_que_les_ports_ouverts(scan):
    texte = to_markdown(scan)
    assert "| 9999 |" in texte
    assert "| 24 |" not in texte


def test_json_valide_et_complet(scan):
    data = json.loads(to_json(scan))
    assert data["started_at"] == "2026-01-01T00:00:00+00:00"
    assert [p["port"] for p in data["ports"]] == [24, 9999]


@pytest.mark.parametrize("chemin, force, attendu", [
    ("rapport.json", None, "json"),
    ("rapport.MD", None, "md"),
    ("rapport.html", None, "html"),
    ("sans_extension", "json", "json"),
])
def test_choisir_format(chemin, force, attendu):
    assert choisir_format(chemin, force) == attendu


def test_choisir_format_inconnu():
    with pytest.raises(ValueError):
        choisir_format("rapport.txt")


def test_write_report(scan, tmp_path):
    fichier = tmp_path / "rapport.md"
    write_report(scan, str(fichier), "md")
    assert "Bannière" in fichier.read_text(encoding="utf-8")
