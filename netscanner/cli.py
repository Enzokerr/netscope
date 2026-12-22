"""Interface en ligne de commande du scanner."""
import argparse
import socket
from netscanner.display import afficher
from netscanner.scanner import run_scan

from netscanner.report import choisir_format, write_report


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
    parser = argparse.ArgumentParser(prog="netscan", description="Scanner de ports TCP")
    parser.add_argument("target", help="IP ou nom d'hôte à scanner")
    parser.add_argument("-p", "--ports", default="1-1024", help="ex. 22,80,8000-8010")
    parser.add_argument("-t", "--timeout", type=float, default=1.0, help="délai en secondes")
    parser.add_argument("-w", "--workers", type=int, default=100, help="nombre de tests simultanés")
    parser.add_argument("-v", "--verbose", action="store_true", help="affiche plus de détails")
    parser.add_argument("-o", "--output", help="fichier du rapport (.json, .md ou .html)")
    parser.add_argument("--format", choices=["json", "md", "html"], help="force le format du rapport")
    args = parser.parse_args()

    # 1) Vérifier toutes les entrées AVANT de scanner
    try:
        ip = resolve_target(args.target)
        list_port = parse_port(args.ports)
        if args.workers < 1:
            raise ValueError("il faut au moins 1 worker")
        if args.timeout <= 0:
            raise ValueError("le délai doit être positif")
        if args.output:
            fmt = choisir_format(args.output, args.format)
    except ValueError as e:
        parser.error(str(e))

    # 2) Scanner
    try:
        scan = run_scan(args.target, ip, list_port, args.timeout, args.workers, vars(args))
    except KeyboardInterrupt:
        print("\nScan interrompu.")
        return

    # 3) Afficher
    afficher(scan, args.verbose)

    # 4) Écrire le rapport, si demandé
    if args.output:
        try:
            write_report(scan, args.output, fmt)
        except OSError as e:
            parser.exit(1, f"impossible d'écrire le rapport : {e}\n")
        print(f"Rapport écrit dans {args.output}")


if __name__ == "__main__":
    main()