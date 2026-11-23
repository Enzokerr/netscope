import socket
import argparse

import time

from netscanner import scanner as sc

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


def main():
    #crée l'objet qui va analyser la ligne de commande. 
    # prog est le nom affiché dans l'aide, 
    # description une phrase de présentation.
    parser = argparse.ArgumentParser(prog="netscan",description="Scanner de ports TCP")

    #Ici on prend le premier argument comme il n'y a pas de tiret alors argument obligatoire(Ex 192.168.56.101)
    parser.add_argument("target",help="IP ou nom d'hôte à scanner") 

    #Arguments optionnel
    parser.add_argument("-p", "--ports", default="1-1024", help="ex. 22,80,8000-8010")
    parser.add_argument("-t", "--timeout", type=float, default=1.0, help="délai en secondes")
    parser.add_argument("-v", "--verbose", action="store_true", help="affiche plus de détails")
    args = parser.parse_args()

    try:
        #On récupère la cible pour la transformet en adresse IPv4 (pour vérifier qu'on ne met pas n'importe quoi)
        ip = resolve_target(args.target)   
        #on récupère args.ports pour le transformer en liste (car sinon c'est un string)
        list_port = parse_port(args.ports)
    except ValueError as e:
        parser.error(str(e))

    if args.verbose:
        print("Cible :",args.target,"il y a ",len(list_port),"à scanner avec un délai de ",args.timeout)

    #Le chronomètre
    debut = time.perf_counter()

    #Affiche la cible
    print("cible :", args.target)

    nb_ports_ouvert = 0

    #Affichage des ports avec leur état
    for port in list_port:

        etat =  sc.scan_port(ip,port,timeout=args.timeout)

        if etat == "open":
            nb_ports_ouvert += 1

        #Affichage en fonction de l'option choisi : 
        if etat == "open" or args.verbose:
            print("port :",port,":",etat)

    #Calcul de la durée et affichage des resultat
    duree = time.perf_counter() - debut

    print("Le scan à durée",duree,"avec",nb_ports_ouvert,"ouvert(s) parmis",len(list_port))


if __name__ == "__main__":
    main()