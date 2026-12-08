"""Scan de ports TCP et orchestration du scan complet."""
import socket
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone

from netscanner import __version__
from netscanner.models import PortResult, ScanResult
from netscanner.probes import clean_banner, enrich, grab_banner
from netscanner.services import identify

def scan_port(host: str, port: int, timeout: float = 1.0) -> str:
    """Teste un port TCP et renvoie "open", "closed" ou "filtered"."""
    with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as s:
        s.settimeout(timeout)
        try:
            s.connect((host,port))
        except ConnectionRefusedError:
            return "closed"
        except TimeoutError:
            return "filtered"
        #Autres erreurs réseau on considère le port filtré aussi
        except OSError:
            return "filtered"
        return "open"


def scan_ports(host:str, ports:list[int], timeout:float = 1.0, workers:int=100) -> dict[int,str]:
    """Teste tous les ports en parallèle et renvoie {port: état}, trié par port."""
    resultat = {}
    #ThreadPoolExecutor permet d'éxecuter plusieurs tache en meme temps
    #Ici on éxecute 100 thread en même temps pour gagner en efficacité
    #Si une tache arrive 3 cas possible :
    #   - soit elle est executé directement car un thread est libre
    #   - soit elle crée un nouveau thread (jusqu'a max_workers)
    #   - soit elle attend dans une file avec un algo d'ordonnancement (inconnu)
    with ThreadPoolExecutor(max_workers=workers) as executor:

        #Ici on envoie à la fonction scan_port chaque port de la liste ports
        futures = {executor.submit(scan_port,host,port,timeout): port for port in ports}

        try:
            for fut in as_completed(futures):
                port = futures[fut]
                resultat[port] = fut.result()
        except KeyboardInterrupt:
            executor.shutdown(wait=False, cancel_futures=True)
            raise
    return dict(sorted(resultat.items()))


def identifier_ports(ip: str, ports: list[int], timeout: float, workers: int) -> dict[int, tuple[str, str, dict]]:
    """Pour chaque port : (service, bannière, détails), en parallèle."""

    def analyser(port):
        banniere = clean_banner(grab_banner(ip, port, timeout))   # TP4 : ce que le service dit
        service = identify(banniere, port)                       # TP4 : quel service
        details = enrich(service, ip, port, banniere, timeout)   # TP5 : les infos utiles
        return service, banniere, details

    with ThreadPoolExecutor(max_workers=workers) as ex:
        # map garde l'ordre des ports : zip associe chaque port à son résultat
        return dict(zip(ports, ex.map(analyser, ports)))


def run_scan(target: str, ip: str, ports: list[int], timeout: float,
             workers: int, arguments: dict) -> ScanResult:
    """Scanne les ports, identifie les services ouverts et renvoie un ScanResult."""
    started_at = datetime.now(timezone.utc)   # l'heure de début, pour le rapport
    debut = time.perf_counter()                # le chronomètre, pour la durée

    # 1) Quels ports sont ouverts ? (TP3)
    etats = scan_ports(ip, ports, timeout, workers)
    ouverts = [port for port, etat in etats.items() if etat == "open"]

    # 2) Bannière, service et détails des ports ouverts (TP4, TP5)
    infos = identifier_ports(ip, ouverts, timeout, workers)

    # 3) Une fiche PortResult par port scanné
    resultats = []
    for port, etat in etats.items():
        if port in infos:
            service, banniere, details = infos[port]
            resultats.append(PortResult(port, etat, service, banniere, details))
        else:
            resultats.append(PortResult(port, etat))

    # 4) La fiche du scan complet
    return ScanResult(
        target=target,
        ip=ip,
        started_at=started_at,
        duration=time.perf_counter() - debut,
        arguments=arguments,
        tool_version=__version__,
        ports=resultats,
    )

"""
if __name__ == "__main__":
    print("8000 :",scan_port("127.0.0.1",8000))
    print("8001 :", scan_port("127.0.0.1", 8001))
    print("10.255.255.1:80 : ",scan_port("10.255.255.1:80",80,timeout=2))
"""
"""
if __name__ == "__main__":
    cible = "192.168.56.101"  # L'IP de la VM récupéré sur celle ci avec ifconfig eth0
    for port in (21, 22, 9999):
        print(port, ":", scan_port(cible, port))
"""
















"""
#Creation socket
# AF_INET = IPv4
# SOCK_STREAM = TCP
socket_test = socket.socket(socket.AF_INET,socket.SOCK_STREAM)

# mettre un delai a 30 sec
socket_test.settimeout(30)

#! avant de lancer connect, il faut lancer le serv local sur le port 8000 sur un autre terminal
# python3 -m http.server 8000 --bind 127.0.0.1
socket_test.connect(("127.0.0.1",8000))

# Ici on envoie un mss au serveur (le b signifie bytes)
socket_test.send(b"GET / HTTP/1.0\r\n\r\n")
"""