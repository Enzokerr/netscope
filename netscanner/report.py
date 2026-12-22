"""Export d'un ScanResult en JSON, Markdown ou HTML."""
import html
import json
from dataclasses import asdict
from pathlib import Path

from jinja2 import Environment, PackageLoader

from netscanner.models import ScanResult


def to_json(scan: ScanResult) -> str:
    """Rapport JSON : tout le scan, y compris les ports fermés."""
    data = asdict(scan)
    data["started_at"] = scan.started_at.isoformat()  # JSON ne connaît pas les dates
    return json.dumps(data, indent=2, ensure_ascii=False)


def echapper_md(texte: str) -> str:
    """Neutralise le HTML et les | qui casseraient le tableau."""
    return html.escape(texte, quote=False).replace("|", "\\|")


def to_markdown(scan: ScanResult) -> str:
    """Rapport Markdown : métadonnées puis tableau des ports ouverts."""
    lignes = [
        f"# Rapport de scan : {echapper_md(scan.target)}",
        "",
        f"- **IP** : {scan.ip}",
        f"- **Date** : {scan.started_at.isoformat()}",
        f"- **Durée** : {scan.duration:.2f} s",
        "",
        "| Port | Service | Bannière |",
        "|---|---|---|",
    ]
    for p in scan.ports:
        if p.state == "open":
            lignes.append(f"| {p.port} | {echapper_md(p.service)} | {echapper_md(p.banner)} |")
    return "\n".join(lignes) + "\n"


def to_html(scan: ScanResult) -> str:
    """Rapport HTML. autoescape=True protège des bannières contenant du HTML (XSS)."""
    env = Environment(loader=PackageLoader("netscanner", "templates"), autoescape=True)
    return env.get_template("report.html.j2").render(scan=scan)


# Après les fonctions, comme ENRICHERS au TP5
FORMATS = {".json": "json", ".md": "md", ".html": "html"}
EXPORTS = {"json": to_json, "md": to_markdown, "html": to_html}


def choisir_format(chemin: str, force: str | None = None) -> str:
    """Format du rapport d'après l'extension, sauf si --format l'impose."""
    if force:
        return force
    extension = Path(chemin).suffix.lower()
    if extension not in FORMATS:
        raise ValueError(f"format inconnu pour '{chemin}' : utilise .json, .md, .html ou --format")
    return FORMATS[extension]


def write_report(scan: ScanResult, chemin: str, fmt: str) -> None:
    """Génère le rapport et l'écrit dans le fichier."""
    Path(chemin).write_text(EXPORTS[fmt](scan), encoding="utf-8")