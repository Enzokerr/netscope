"""Lecture des ports et de la cible donnés par l'utilisateur."""
import socket

import pytest

from netscanner.cli import parse_port, resolve_target


@pytest.mark.parametrize("spec, attendu", [
    ("22", [22]),
    ("80,22", [22, 80]),                # trié
    ("22,22,20-23", [20, 21, 22, 23]),  # sans doublon
    (" 22 , ,80,", [22, 80]),           # espaces et morceaux vides ignorés
    ("1,65535", [1, 65535]),            # les deux bornes sont acceptées
])
def test_parse_port_valide(spec, attendu):
    assert parse_port(spec) == attendu


@pytest.mark.parametrize("spec", ["abc", "0", "65536", "30-20", "", "-5", "1-2-3"])
def test_parse_port_invalide(spec):
    with pytest.raises(ValueError):
        parse_port(spec)


def test_resolve_target_garde_une_ip():
    assert resolve_target("127.0.0.1") == "127.0.0.1"


def test_resolve_target_nom_inconnu(monkeypatch):
    # On simule l'échec du DNS : le test marche même sans connexion Internet
    def echec(nom):
        raise socket.gaierror

    monkeypatch.setattr(socket, "gethostbyname", echec)
    with pytest.raises(ValueError, match="impossible de trouver"):
        resolve_target("nom.invalide")
