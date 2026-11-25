"""Test de ports TCP par connexion complète (connect scan)."""
import socket

from concurrent.futures import ThreadPoolExecutor, as_completed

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


"""
if __name__ == "__main__":
    print("8000 :",scan_port("127.0.0.1",8000))
    print("8001 :", scan_port("127.0.0.1", 8001))
    print("10.255.255.1:80 : ",scan_port("10.255.255.1:80",80,timeout=2))
"""

if __name__ == "__main__":
    cible = "192.168.56.101"  # L'IP de la VM récupéré sur celle ci avec ifconfig eth0
    for port in (21, 22, 9999):
        print(port, ":", scan_port(cible, port))

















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