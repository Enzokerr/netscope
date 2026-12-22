"""États des ports et scan complet, sur des faux services locaux."""
from netscanner import scanner
from netscanner.scanner import identifier_ports, run_scan, scan_port, scan_ports


def test_scan_port_ouvert(faux_service):
    assert scan_port("127.0.0.1", faux_service(b"")) == "open"


def test_scan_port_ferme(port_ferme):
    assert scan_port("127.0.0.1", port_ferme) == "closed"


def test_scan_port_filtre(monkeypatch):
    # Un port filtré ne répond jamais : on simule le délai dépassé
    def delai_depasse(self, adresse):
        raise TimeoutError

    monkeypatch.setattr(scanner.socket.socket, "connect", delai_depasse)
    assert scan_port("127.0.0.1", 80) == "filtered"


def test_scan_ports_trie_les_resultats(faux_service):
    ports = [faux_service(b"") for _ in range(5)]
    resultats = scan_ports("127.0.0.1", sorted(ports, reverse=True))
    assert list(resultats) == sorted(ports)


def test_run_scan(faux_service, port_ferme):
    ouvert = faux_service(b"SSH-2.0-OpenSSH_9.6\r\n")
    scan = run_scan("127.0.0.1", "127.0.0.1", [ouvert, port_ferme], 1, 10, {})
    assert scan.count_by_state() == {"open": 1, "closed": 1}
    fiche = next(p for p in scan.ports if p.port == ouvert)
    assert fiche.service == "ssh"
    assert fiche.details["version"] == "9.6"


def test_https_reconnu_quand_le_serveur_repond_400(monkeypatch):
    # Un serveur HTTPS à qui on parle en HTTP clair répond souvent « 400 Bad Request »
    faux_details = {"http": {"status": 400}, "https": {"tls_version": "TLSv1.3"}}
    monkeypatch.setattr(scanner, "grab_banner", lambda *args: b"HTTP/1.1 400 Bad Request\r\n")
    monkeypatch.setattr(scanner, "enrich", lambda service, *args: faux_details[service])
    service, _, details = identifier_ports("exemple", [443], 1, 1)[443]
    assert service == "https"
    assert details == {"tls_version": "TLSv1.3"}
