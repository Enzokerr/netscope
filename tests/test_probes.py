"""Récupération, nettoyage et analyse des bannières."""
from netscanner.probes import clean_banner, enrich, enrich_http, enrich_ssh, grab_banner

REPONSE_HTTP = (
    b"HTTP/1.1 200 OK\r\n"
    b"Server: Apache/2.2.8 (Ubuntu)\r\n"
    b"X-Frame-Options: DENY\r\n"
    b"\r\n"
    b"<html><TITLE>Ma\npage</TITLE></html>"
)


def test_clean_banner_retire_les_retours_a_la_ligne():
    assert clean_banner(b"220 (vsFTPd 2.3.4)\r\n") == "220 (vsFTPd 2.3.4)"


def test_clean_banner_neutralise_les_sequences_du_terminal():
    assert "\x1b" not in clean_banner(b"\x1b[31mROUGE\x1b[0m")


def test_clean_banner_accepte_du_binaire():
    assert clean_banner(b"\xff\xfd\x18\x00").isprintable()


def test_clean_banner_limite_la_longueur():
    assert len(clean_banner(b"A" * 10_000)) == 200


def test_grab_banner(faux_service):
    port = faux_service(b"SSH-2.0-OpenSSH_9.6\r\n")
    assert grab_banner("127.0.0.1", port) == b"SSH-2.0-OpenSSH_9.6\r\n"


def test_grab_banner_port_ferme(port_ferme):
    assert grab_banner("127.0.0.1", port_ferme) == b""


def test_enrich_ssh():
    details = enrich_ssh("", 22, "SSH-2.0-OpenSSH_4.7p1 Debian-8ubuntu1", 1)
    assert details == {
        "proto": "2.0",
        "software": "OpenSSH",
        "version": "4.7p1",
        "comment": "Debian-8ubuntu1",
        "ssh1_supporte": False,
    }


def test_enrich_ssh_signale_la_version_1():
    assert enrich_ssh("", 22, "SSH-1.99-OpenSSH_3.9p1", 1)["ssh1_supporte"] is True


def test_enrich_http(faux_service):
    details = enrich_http("127.0.0.1", faux_service(REPONSE_HTTP), "", 1)
    assert details["status"] == 200
    assert details["server"] == "Apache/2.2.8 (Ubuntu)"
    assert details["title"] == "Ma page"
    assert "x-frame-options" not in details["entetes_securite_manquants"]
    assert "content-security-policy" in details["entetes_securite_manquants"]


def test_enrich_ne_plante_pas_sur_une_reponse_absurde(faux_service):
    port = faux_service(b"n'importe quoi")
    assert "réponse non HTTP" in enrich("http", "127.0.0.1", port, "", 1)["error"]


def test_enrich_service_sans_enrichisseur():
    assert enrich("telnet", "127.0.0.1", 23, "", 1) == {}
