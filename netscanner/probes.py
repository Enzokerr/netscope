import socket
import re
import ssl
from datetime import datetime, timezone

from cryptography import x509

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


def recv_all(s: socket.socket, max_bytes: int = 65536) -> bytes:
    """Lit jusqu'à ce que le serveur ferme la connexion, sans dépasser max_bytes."""
    morceaux = []
    total = 0
    while total < max_bytes:
        try:
            morceau = s.recv(4096)
        except TimeoutError:
            break                 # le serveur ne ferme pas : on garde ce qu'on a
        if not morceau:
            break                 # b"" : le serveur a fermé, la réponse est complète
        morceaux.append(morceau)
        total += len(morceau)
    return b"".join(morceaux)[:max_bytes]


#Pour toutes le bannières SSH
SSH_BANNER = re.compile(
    r"^SSH-(?P<proto>[\d.]+)-(?P<software>[^_\s]+)_?(?P<version>\S*)\s*(?P<comment>.*)$"   
)



def enrich_ssh(host: str, port: int, banner: str, timeout: float) -> dict:
    """Découpe une bannière SSH en champs : protocole, logiciel, version, commentaire."""

    #Verifier que notre bannière appartient bien au service SSH avev son format
    #Découpe la bannière en fonction de proto software version et comment comme indiqué ci dessus
    m = SSH_BANNER.match(banner)
    if m is None:
        raise ValueError(f"bannière SSH inattendue : {banner!r}")

    #Ici on récupère notre m en le regroupant dans un dictionnaire
    details = m.groupdict()
    # Les protocoles 1.x (et 1.99, qui accepte encore la v1) sont cassés
    details["ssh1_supporte"] = details["proto"].startswith("1")
    return details


HTML_TITLE = re.compile(rb"<title[^>]*>(.*?)</title>", re.I | re.S)

ENTETES_SECURITE = (
    "strict-transport-security",
    "content-security-policy",
    "x-frame-options",
    "x-content-type-options",
)


def enrich_http(host: str, port: int, banner: str, timeout: float) -> dict:
    """Code de statut, en-têtes intéressants, titre de la page et en-têtes de sécurité absents."""
    requete = f"GET / HTTP/1.0\r\nHost: {host}\r\nUser-Agent: netscan\r\n\r\n".encode()
    with socket.create_connection((host, port), timeout=timeout) as s:
        s.sendall(requete)
        reponse = recv_all(s)

    # En-têtes et corps sont séparés par la première ligne vide
    tete, _, corps = reponse.partition(b"\r\n\r\n")
    lignes = tete.split(b"\r\n")

    # Première ligne : "HTTP/1.1 200 OK"
    premiere = clean_banner(lignes[0]).split(" ")
    if len(premiere) < 2 or not premiere[0].startswith("HTTP/"):
        raise ValueError(f"réponse non HTTP : {clean_banner(reponse[:80])!r}")

    # Lignes suivantes : "Nom: valeur", rangées avec le nom en minuscules
    entetes = {}
    for ligne in lignes[1:]:
        nom, sep, valeur = ligne.partition(b":")
        if sep:
            entetes[clean_banner(nom).lower()] = clean_banner(valeur)

    details = {"status": int(premiere[1])}
    for nom in ("server", "x-powered-by", "location"):
        if nom in entetes:
            details[nom] = entetes[nom]

    m = HTML_TITLE.search(corps)
    if m:
        details["title"] = clean_banner(m.group(1))

    details["entetes_securite_manquants"] = [h for h in ENTETES_SECURITE if h not in entetes]
    return details

def enrich_tls(host: str, port: int, banner: str, timeout: float) -> dict:
    """Version TLS, suite de chiffrement et informations du certificat."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False           # un scanner doit accepter les certificats invalides...
    ctx.verify_mode = ssl.CERT_NONE      # ... puisque ce sont eux qu'il doit signaler
    ctx.minimum_version = ssl.TLSVersion.TLSv1   # accepter aussi les vieux serveurs pour pouvoir les signaler

    with socket.create_connection((host, port), timeout=timeout) as brut:
        with ctx.wrap_socket(brut, server_hostname=host) as tls:
            version = tls.version()                   # "TLSv1.3"
            suite, _, bits = tls.cipher()             # ("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256)
            der = tls.getpeercert(binary_form=True)   # le certificat brut

    cert = x509.load_der_x509_certificate(der)

    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        noms = san.value.get_values_for_type(x509.DNSName)
    except x509.ExtensionNotFound:
        noms = []

    expiration = cert.not_valid_after_utc
    return {
        "tls_version": version,
        "cipher": suite,
        "bits": bits,
        "subject": cert.subject.rfc4514_string(),
        "issuer": cert.issuer.rfc4514_string(),
        "san": noms,
        "not_before": cert.not_valid_before_utc.isoformat(),
        "not_after": expiration.isoformat(),
        "self_signed": cert.subject == cert.issuer,
        "expired": expiration < datetime.now(timezone.utc),
    }

ENRICHERS = {
    "ssh": enrich_ssh,
    "http": enrich_http,
    "https": enrich_tls,
}

def enrich(service: str, host: str, port: int, banner: str, timeout: float) -> dict:
    fonction = ENRICHERS.get(service)
    if fonction is None:
        return {}                     # pas d'enrichisseur pour ce service
    try:
        return fonction(host, port, banner, timeout)
    except Exception as e:
        return {"error": str(e)}      # un enrichisseur qui plante ne doit pas arrêter le scan








"""
if __name__ == "__main__":
    cible = "192.168.56.101"
    for p in (21, 22, 23, 25, 80):
        brut = grab_banner(cible, p)
        print(p, brut[:60])
        print("  ->", clean_banner(brut))
"""