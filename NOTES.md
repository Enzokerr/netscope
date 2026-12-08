# Les notes

## TP0
un port entre 1 et 65535
une cible = une machine avec des services qui écoutent

source .venv/bin/activate pour activer l'environnement virtuel
deactivate pour le desactiver

127.0.0.1 adresse utilisé par chaque machine pour se parler à elle même sans passer par le réseau

### Cible 1 : serveur local

python3 -m http.server 8000 --bind 127.0.0.1
 - le --bind permet de limiter le serv à ma machine (sans ca qulqu sur le meme wifi pourrai lire les fichiers)

ss -tlnp | grep 8000
   -ss liste les connexions :
   - t = TCP
   - l = listen (port en écoute)
   - n numéros
   - p programme responsable

nmap est un scanner réseau de référence. Il servira de comparaison avec notre scanner réseau.
nmap -sT -sV -p 8000 127.0.0.1
 - sT demande un "TCP connect scan" 
 - sV permet de parler au service directement et lit sa réponse

 ### Cible 2 : VM  Metasploitable 2
 Il s'agit d'une Vieille VM contenant plusieurs services vulnérables.
 La VM simule un ordinateur complet
 On l'utilise pour s'entrainer

 sudo loqdkeys fr

 ifconfig eth0 pour avoir les config de la machine
 inet addr: 192.168.56.101

 ping -c 3 192.168.56.101
 permet d'envoyer 3 paquets afin de voir si la VM répond 

 sudo halt : pour éteindre la VM

 ### Cible 3 : des Cibles Docker
Les dockers partage l'OS de notre ordi
 docker run hello-world : pour voir si docker bien installé

 docker run -d --name cible-web -p 8080:80 nginx

 -d lance le conteneur en arrière-plan. 
 --name lui donne un nom. 
 -p 8080:80 relie le port 8080 de ta machine au port 80 du conteneur. 
 nginx est l'image à utiliser, téléchargée automatiquement la première fois.

 vérifier que le serveur est bien allumé : 
 docker ps
curl -I http://127.0.0.1:8080

pour arrêter le serv : 
docker stop cible-web cible-redis

pour supprimer le docker :
docker rm cible-web cible-redis

## TP1
 Création de socket : 
 Une socket = point de connexion = une tentative de connection

 un équipement ou un logiciel entre moi et la cible peut faire paraître un port ouvert alors qu’il ne l’est pas
 Exemple TP1, le port 5000 affiche timed out quand on essaye de se co alors que le serv est fermé
 Par contre le port 80 lui n'affiche pas timed out et est marqué ouvert (faux positifs)
 Donc l'état connect ne veut pas forcément dire que le port est ouvert.
 Egalement quand le serveur est fermé, le port 8000 passe à fermé (car on a fermé le serv lancé sur le port 8000)

 J'ai testé la fonction scan_port() sur le serveur local port 8000 afin de comprendre les états d'un port
 J'ai ensuite activé la VM metasploitable2 pour relancer des tests sur les ports 21 22 et 9999.
 avec la commande suivante j'ai changé l'état du port 22 qui était ouvert (cela permet de le mettre à l'état  filtré):
 sudo iptables -I INPUT -p tcp --dport 22 -j DROP

Pour enlever l'état filtré on tape la même commande mais à la place du -I on met -D pour delete 
Pour mettre un port à l'état closed on utilise REJECT au lieu de DROP

Pour connaitre les règles actives sur la VM on utilise
sudo iptables -L INPUT liste les règles actives

interrogations : Est ce que mon scanner est detecté par la machine scanné ?


from netscanner.scanner import scan_port


## TP2

Fonction parse_ports permettant de passer d'un str à une liste de int trié de ports
Fonction resolve_target qui renvoie l'adresse IPv4 d'un nom d'hôte ou d'une IP

Ajout des arguments positionel obligatoire (sans tiret)
Ajout des arguments non obligatoire (avec un seul ou 2 tirets)

J'ai utilisé scan_port dans cli.py pour pouvoir scanner les ports donné en entré. 
Il faut maintenant afficher seulement ceux ouverts et si besoin tous les ports avec l'option -v
J'ai rajouté le scanner dans le main pou pouvoir l'appeler et faire des tests avec la VM.

J'ai scanner les 1024 ports de la VM et j'en ai trouvé 12 ouverts cela à pris 10 sec à peut près
Pour passer à un scan de 2sec j'ai mit O.2 de timeout


J'ai utilisé le scanner nmap pour comparer les résultats et j'ai bien trouvé les 12 mêmes ports ouverts
nmap -sT -p 1-1024 192.168.56.101

## TP3

notion de workers permettant d'éxecuter plusieurs thread en même temps pour gagner du temps
Ajout d'une option -w pour spécifier le nombre de workers
gérer l'exception KeyboardInterrupt pour afficher un message d'erreur
comparaison avec Nmap qui est beaucoup plus rapide


## TP4

Ici nous nous sommes interressé à reconnaitre les services.
D'abord avec les Bannières, qu'on clean puis qu'on chercher dans notre liste de signature.
Si celle ci n'est pas trouvé alors on cherche avec le numéro dans notre dictionnaire de port courant.
Si nous le trouvons pas alors on utilise la bibliothèque getservbyport 

J'ai ensuite relié le tout dans cli.py dans le main afin de pouvoir appeler le scanner directement
J'ai remarqué un service qui a comme signature where are you? qui est apparement rsh l'ancetre de ssh

En lancant le scan avec trop de worker en même temps, le scan a manqué les ports ouverts entre 21 et 25 et je me suis retrouvé à 8 ports ouverts sur 1024 au lieu de 12 attendu comme les scan précédent.
Trop de worker en même temps peut cacher des ports ouverts si la connexion est trop lente avec le réseau.
L'autre solution serait de mettre un timeout plus long (car 1 seconde par défaut) mais le scan sera donc plus lent ...

## TP5

Dans ce TP Nous nous sommes interressé aux enrichisseurs par services.
J'ai fait 3 fonctions enrichisseur:
   une pour le service http ou je devais envoyer une requete GET grâce à une socket
   une pour ssh 
   une pour tls

pour récuperer les infos j'ai utilisé les bannières du TP4 pour afficher les informations utiles pour le service ssh
Pour html et tls j'ai du me reconnecter aux service pour avoir l'entete html et le certificat tls

Pour améliorer le scanner il faudra ensuite agrandir la liste d'enrichisseur dans le dictionnaire.
Ici je me suis interressé à 3 types d'enrichisseur différents

J'ai ensuite relié la fonction enrichisseur principale à cli.py pour l'ajouter au scanner afin d'afficher sous les ports ces informations importantes

## TP6

Dans ce TP j'ai fait de la refactorisation pour séparer les rôles de chaque fichier

Dans models.py, j'ai créé deux dataclasses : PortResult (port, état, service, bannière, détails) et ScanResult (cible, IP, date de début en UTC, durée, arguments, version de l'outil, liste des ports). Elles remplacent les tuples et dictionnaires éparpillés.

ScanResult a une méthode  compte les ports par état.

J'ai ajouté __version__ = "0.1.0" dans __init__.py.

Dans scanner.py, run_scan gère tout le scan (ports, bannières, services, détails) et renvoie un seul objet ScanResult. identifier_ports y a été déplacée depuis cli.py.

Dans display.py, afficher(scan, verbose) affiche le tableau et un résumé à partir du ScanResult.
cli.py ne fait plus que lire et vérifier les arguments

J'ai supprimé les anciens blocs de test

Le scanner renvoie les mêmes résultat qu'avant, il n'y a pas de ligne en plus ou en moins ou de ports pas detecté etc...

