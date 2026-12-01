from socket import getservbyport
import re


PORT_COURANT = {
    21: "ftp",
    22: "ssh",
    23: "telnet",
    25: "smtp",
    53: "dns",
    80: "http",
    110: "pop3",
    111: "rpcbind",
    139: "netbios",
    143: "imap",
    443: "https",
    445: "smb",
    3306: "mysql",
    3389: "rdp",
    5432: "postgresql",
    6379: "redis",
    8080: "http",
}

SIGNATURES = [
    (re.compile(r"^SSH-\d"), "ssh"),
    (re.compile(r"^HTTP/\d"), "http"),
    (re.compile(r"^220.*(ftp|vsftpd|filezilla|proftpd)", re.I), "ftp"),
    (re.compile(r"^220.*(smtp|postfix|exim|sendmail)", re.I), "smtp"),
    (re.compile(r"^\+OK"), "pop3"),
    (re.compile(r"^\* OK"), "imap"),
    (re.compile(r"^RFB \d"), "vnc"),
    (re.compile(r"^:\S+ NOTICE"), "irc"),
]

def guess_service(port:int) -> str:
    if port in PORT_COURANT:
        return (PORT_COURANT[port])
    else:
        try:
            res = getservbyport(port,"tcp") #On précise le type du port 
            return res
        except OSError:
            return "unknown"

def identify(banner: str, port: int) -> str:
    """Nom du service d'après sa bannière ; à défaut, d'après le numéro de port."""
    for motif, nom in SIGNATURES:
        if motif.search(banner):
            return nom
    return guess_service(port)

if __name__ == "__main__":
    port = 3306
    print(guess_service(port))
    exemples = [
        ("SSH-2.0-OpenSSH_4.7p1 Debian-8ubuntu1", 22),
        ("220 (vsFTPd 2.3.4)", 21),
        ("220 metasploitable.localdomain ESMTP Postfix (Ubuntu)", 25),
        ("HTTP/1.0 200 OK Server: SimpleHTTP/0.6 Python/3.12", 2121),
        ("SSH-2.0-OpenSSH_9.6", 2222),
        ("", 21),
        ("", 54321),
    ]
    for banniere, port in exemples:
        print(f"{port:<6}{identify(banniere, port):<8}{banniere}")