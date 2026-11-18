"""Test de ports TCP par connexion complète (connect scan)."""
print("test")
import socket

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