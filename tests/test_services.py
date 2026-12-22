"""Identification des services."""
import pytest

from netscanner.services import guess_service, identify


@pytest.mark.parametrize("banniere, port, attendu", [
    ("SSH-2.0-OpenSSH_4.7p1 Debian-8ubuntu1", 22, "ssh"),
    ("220 (vsFTPd 2.3.4)", 21, "ftp"),
    # FTP et SMTP commencent tous les deux par 220
    ("220 metasploitable.localdomain ESMTP Postfix (Ubuntu)", 25, "smtp"),
    # La bannière l'emporte sur le numéro de port
    ("HTTP/1.0 200 OK Server: SimpleHTTP/0.6", 21, "http"),
    ("SSH-2.0-OpenSSH_9.6", 80, "ssh"),
    # Rien de reconnu : on se rabat sur le numéro
    ("", 21, "ftp"),
    ("Where are you?", 3306, "mysql"),
])
def test_identify(banniere, port, attendu):
    assert identify(banniere, port) == attendu


def test_guess_service_inconnu():
    assert guess_service(54321) == "unknown"
