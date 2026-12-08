"""Affichage des résultats dans le terminal."""
from netscanner.models import ScanResult


def afficher_details(details: dict) -> None:
    """Affiche les détails d'un port en retrait, une information par ligne."""
    for cle, valeur in details.items():
        if isinstance(valeur, list):
            valeur = ", ".join(valeur) if valeur else "aucun"
        print(f"{'':<7}└ {cle} : {valeur}")


def afficher(scan: ScanResult, verbose: bool = False) -> None:
    """Affiche le tableau des ports, puis un résumé."""
    if verbose:
        print(f"Cible : {scan.target} ({scan.ip})")
        print(f"Début : {scan.started_at:%Y-%m-%d %H:%M:%S} UTC")
        print(f"Délai {scan.arguments.get('timeout')} s, {scan.arguments.get('workers')} workers")
        print()

    print(f"{'PORT':<7}{'ÉTAT':<10}{'SERVICE':<10}BANNIÈRE")
    for p in scan.ports:
        if p.state == "open":
            print(f"{p.port:<7}{p.state:<10}{p.service:<10}{p.banner[:60]}")
            afficher_details(p.details)
        elif verbose:
            print(f"{p.port:<7}{p.state:<10}")

    comptes = scan.count_by_state()
    resume = ", ".join(f"{n} {etat}" for etat, n in comptes.items())
    print(f"\n{len(scan.ports)} port(s) scanné(s) : {resume}. Durée : {scan.duration:.2f} s")