import argparse
import socket
import time

from netscanner.scanner import scan_ports
from netscanner.probes import grab_banner, clean_banner
from netscanner.services import identify


def parse_port(spec: str) -> list[int]:
    """Transforme "22,80,8000-8010" en liste triée de ports, sans doublon."""

    ports = set()  # pour éviter d'avoir des doublons

    for morceau in spec.split(","):
        morceau = morceau.strip()
        if not morceau:
            continue  # dans le cas où on a 80,,20 par exemple

        try:
            # cas où dans la liste on a 8000-8010, donc une plage de 11 ports
            if "-" in morceau:
                debut_txt, fin_txt = morceau.split("-", 1)
                debut, fin = int(debut_txt), int(fin_txt)
            else:
                debut = int(morceau)
                fin = int(morceau)
        except ValueError:
            raise ValueError("port invalide")

        if not (1 <= debut <= 65535 and 1 <= fin <= 65535):
            raise ValueError("port inexistant, pas dans l'intervalle [1,65535]")
        if debut > fin:
            raise ValueError("plage à l'envers")

        ports.update(range(debut, fin + 1))

    if not ports:
        raise ValueError("aucun port indiqué")
    return sorted(ports)


def resolve_target(cible: str) -> str:
    """Renvoie l'adresse IPv4 d'un nom d'hôte ou d'une IP."""
    try:
        return socket.gethostbyname(cible)
    except socket.gaierror:
        raise ValueError(f"impossible de trouver '{cible}'")


def main():
    # Crée l'objet qui va analyser la ligne de commande.
    # prog est le nom affiché dans l'aide,
    # description une phrase de présentation.
    parser = argparse.ArgumentParser(prog="netscan", description="Scanner de ports TCP")

    # Pas de tiret devant : argument positionnel, donc obligatoire (ex. 192.168.56.101)
    parser.add_argument("target", help="IP ou nom d'hôte à scanner")

    # Arguments optionnels
    parser.add_argument("-p", "--ports", default="1-1024", help="ex. 22,80,8000-8010")
    parser.add_argument("-t", "--timeout", type=float, default=1.0, help="délai en secondes")
    parser.add_argument("-w", "--workers", type=int, default=100, help="nombre de tests simultanés")
    parser.add_argument("-v", "--verbose", action="store_true", help="affiche plus de détails")
    args = parser.parse_args()

    try:
        # On transforme la cible en adresse IPv4 (et on vérifie qu'elle existe)
        ip = resolve_target(args.target)
        # On transforme args.ports en liste d'entiers (sinon c'est une chaîne)
        list_port = parse_port(args.ports)
        # ThreadPoolExecutor refuse 0 ou un nombre négatif de workers
        if args.workers < 1:
            raise ValueError("il faut au moins 1 worker")
    except ValueError as e:
        parser.error(str(e))

    if args.verbose:
        print(f"Cible : {args.target} ({ip})")
        print(f"{len(list_port)} port(s) à scanner, délai {args.timeout} s, {args.workers} workers")

        # Le chronomètre
    debut = time.perf_counter()

    try:
        # Étape 1 : quels ports sont ouverts ? (en parallèle, TP3)
        resultats = scan_ports(ip, list_port, args.timeout, args.workers)
        ouverts = [port for port, etat in resultats.items() if etat == "open"]

        # Étape 2 : qu'est-ce qui tourne derrière ? (ports ouverts uniquement, TP4)
        infos = {}
        for port in ouverts:
            banniere = clean_banner(grab_banner(ip, port, args.timeout))
            service = identify(banniere, port)
            infos[port] = (service, banniere)
    except KeyboardInterrupt:
        print("\nScan interrompu.")
        return

    duree = time.perf_counter() - debut

    # Étape 3 : affichage du tableau
    print(f"{'PORT':<7}{'ÉTAT':<10}{'SERVICE':<10}BANNIÈRE")
    for port, etat in resultats.items():
        if etat == "open":
            service, banniere = infos[port]
            print(f"{port:<7}{etat:<10}{service:<10}{banniere[:60]}")
        elif args.verbose:
            print(f"{port:<7}{etat:<10}")

    print(f"{len(ouverts)} port(s) ouvert(s) sur {len(list_port)}, scan terminé en {duree:.2f} s")


if __name__ == "__main__":
    main()