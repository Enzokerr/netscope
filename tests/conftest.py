"""Outils partagés par les tests (pytest charge ce fichier tout seul)."""
import socket
import threading

import pytest


def repondre(conn: socket.socket, banniere: bytes) -> None:
    """Envoie la bannière, puis attend que le client s'en aille."""
    with conn:
        conn.settimeout(2)
        try:
            conn.sendall(banniere)
            conn.shutdown(socket.SHUT_WR)  # « j'ai fini de parler »
            while conn.recv(1024):         # on lit la requête du client jusqu'à son départ
                pass
        except OSError:
            pass  # le client a raccroché tout de suite, comme le fait scan_port


@pytest.fixture
def faux_service():
    """Fabrique des faux services locaux qui envoient une bannière, et renvoie leur port."""
    serveurs = []

    def demarrer(banniere: bytes) -> int:
        srv = socket.create_server(("127.0.0.1", 0))  # port 0 : le système choisit un port libre
        serveurs.append(srv)

        def servir():
            while True:
                try:
                    conn, _ = srv.accept()
                except OSError:
                    return  # le serveur a été fermé : fin du test
                repondre(conn, banniere)

        threading.Thread(target=servir, daemon=True).start()
        return srv.getsockname()[1]

    yield demarrer
    for srv in serveurs:
        srv.close()


@pytest.fixture
def port_ferme() -> int:
    """Un port local où rien n'écoute."""
    with socket.create_server(("127.0.0.1", 0)) as srv:
        return srv.getsockname()[1]
