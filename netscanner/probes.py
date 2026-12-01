import socket

def grab_banner(host:str,port:int,timeout:float = 1.0) -> bytes:

    probe = f"HEAD / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode()
    with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as s:
        s.settimeout(timeout)
        try:
            s.connect((host,port))
            try:
                data = s.recv(1024)
                return data
            except TimeoutError:
                pass # non : il attend sans doute que le client parle

            s.sendall(probe)
            return s.recv(1024)
        except OSError:
            return b""


def clean_banner(data:bytes) -> str:
    texte = data.decode("utf-8", errors="replace")
    resultat = ""
    for c in texte:
        if c.isprintable(): #car \t par exemple ne represente que un seul caractère donc on peut parcourir le str comme ca
            resultat += c
        else:
            resultat += " "
    texte = resultat
    texte = " ".join(texte.split())
    return texte[:200]

if __name__ == "__main__":
    cible = "192.168.56.101"
    for p in (21, 22, 23, 25, 80):
        brut = grab_banner(cible, p)
        print(p, brut[:60])
        print("  ->", clean_banner(brut))