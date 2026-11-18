# Les notes

## TP1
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