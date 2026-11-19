import socket

def parse_port(spec : str) -> list[int] :
    """Transforme "22,80,8000-8010" en liste triée de ports, sans doublon."""

    ports = set() # pour éviter d'avoir des doublons

    for morceau in spec.split(","):
        morceau = morceau.strip()
        if not morceau:
            continue # dans le cas ou on a 80,,20 par exemple

        try:
            # cas ou dans la liste on a 8000-8010 donc une liste de 10 ports
            if "-" in morceau:
                debut_txt,fin_txt = morceau.split("-",1)
                debut, fin = int(debut_txt), int(fin_txt)
            else:
                debut = int(morceau)
                fin = int(morceau)
        except ValueError:
            raise ValueError("port invalide")

        if not (1 <= debut <= 65535 and 1 <= fin <= 65535):
            raise ValueError("port inexistant pas dans l'intervalle [1,65535]")
        if debut >fin:
            raise ValueError("Plage à l'envers")

        ports.update(range(debut, fin +1))

    if not ports:
        raise ValueError("aucun port indiqué")
    return sorted(ports)


def resolve_target(cible: str) -> str:
    """Renvoie l'adresse IPv4 d'un nom d'hôte ou d'une IP."""
    try:
        return socket.gethostbyname(cible)
    except socket.gaierror:
        raise ValueError(f"impossible de trouver '{cible}'")