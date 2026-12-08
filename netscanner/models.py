"""Modèles de données des résultats de scan."""
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime


@dataclass
class PortResult:
    """Le résultat pour un port."""
    port: int
    state: str                      # "open" | "closed" | "filtered"
    service: str = "unknown"
    banner: str = ""
    details: dict = field(default_factory=dict)


@dataclass
class ScanResult:
    """Le résultat d'un scan complet."""
    target: str                     # ce que l'utilisateur a tapé (nom ou IP)
    ip: str                         # l'IP résolue
    started_at: datetime            # début du scan, en UTC
    duration: float                 # en secondes
    arguments: dict                 # les options utilisées (ports, timeout, workers...)
    tool_version: str
    ports: list[PortResult] = field(default_factory=list)

    def count_by_state(self) -> dict[str, int]:
        """Nombre de ports par état, ex. {"open": 12, "closed": 1012}."""
        return dict(Counter(p.state for p in self.ports))