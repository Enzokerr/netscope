# Netscope

Scanner de ports TCP en Python : il trouve les ports ouverts d'une machine, identifie les services qui tournent derrière, en extrait des informations utiles à un audit de sécurité, et génère un rapport JSON, Markdown ou HTML.

J'ai réalisé ce projet pour comprendre comment fonctionne un outil comme Nmap, en écrivant moi-même chaque étape à partir des sockets.

> [!WARNING]
> **Ne scannez que des machines qui vous appartiennent ou pour lesquelles vous avez une autorisation écrite.** En France, l'accès frauduleux à un système informatique est puni par l'article 323-1 du Code pénal. Cet outil est fait pour apprendre, sur un environnement de test.

## Exemple

Scan de [Metasploitable 2](https://docs.rapid7.com/metasploit/metasploitable-2/), une machine virtuelle volontairement vulnérable (extrait) :

```
$ netscan 192.168.56.101
PORT   ÉTAT      SERVICE   BANNIÈRE
21     open      ftp       220 (vsFTPd 2.3.4)
22     open      ssh       SSH-2.0-OpenSSH_4.7p1 Debian-8ubuntu1
       └ proto : 2.0
       └ software : OpenSSH
       └ version : 4.7p1
       └ comment : Debian-8ubuntu1
       └ ssh1_supporte : False
25     open      smtp      220 metasploitable.localdomain ESMTP Postfix (Ubuntu)
80     open      http      HTTP/1.1 200 OK Date: Tue, 22 Dec 2026 12:41:52 GMT Server:
       └ status : 200
       └ server : Apache/2.2.8 (Ubuntu) DAV/2
       └ x-powered-by : PHP/5.2.4-2ubuntu5.10
       └ title : Metasploitable2 - Linux
       └ entetes_securite_manquants : strict-transport-security, content-security-policy, ...
```

## Fonctionnalités

- Scan TCP en parallèle, avec trois états : `open`, `closed`, `filtered`
- Identification des services par leur bannière, puis à défaut par le numéro de port
- Informations détaillées selon le service :
  - **SSH** : protocole, logiciel, version, système
  - **HTTP** : code de statut, `Server`, `X-Powered-By`, titre, en-têtes de sécurité absents
  - **TLS** : version, suite de chiffrement, certificat (sujet, émetteur, noms alternatifs, dates, auto-signé, expiré)
- Rapports JSON, Markdown et HTML

## Installation

Il faut Python 3.10 ou plus récent. Développé et testé sous Linux (WSL 2).

```bash
git clone https://github.com/Enzokerr/netscope.git
cd netscope
python3 -m venv .venv
source .venv/bin/activate
pip install -e .
```

## Utilisation

```bash
netscan 192.168.56.101                      # ports 1 à 1024
netscan 192.168.56.101 -p 22,80,8000-8010   # ports choisis
netscan 192.168.56.101 -v                   # affiche aussi les ports fermés et filtrés
netscan 192.168.56.101 -o rapport.html      # écrit un rapport
```

| Option | Rôle | Défaut |
|---|---|---|
| `-p`, `--ports` | ports à scanner | `1-1024` |
| `-t`, `--timeout` | délai d'attente par connexion, en secondes | `1.0` |
| `-w`, `--workers` | nombre de tests simultanés | `100` |
| `-v`, `--verbose` | affiche tous les ports | |
| `-o`, `--output` | fichier du rapport (`.json`, `.md` ou `.html`) | |
| `--format` | force le format du rapport | selon l'extension |

## Comment ça marche

```
cli.py ──► scanner.py ──► ScanResult ──► display.py  (terminal)
              │                     └──► report.py   (JSON, Markdown, HTML)
              ├─ probes.py    parle aux services
              └─ services.py  reconnaît les services
```

| Fichier | Rôle |
|---|---|
| `cli.py` | lit et vérifie les arguments |
| `scanner.py` | teste les ports et organise le scan |
| `probes.py` | récupère les bannières et les détails (SSH, HTTP, TLS) |
| `services.py` | déduit le nom du service |
| `models.py` | structures de données `PortResult` et `ScanResult` |
| `display.py` | affiche le résultat dans le terminal |
| `report.py` | exporte le résultat |

Le scan ne fait aucun affichage : il renvoie un `ScanResult`, que le terminal et les rapports utilisent de la même façon.

## Choix techniques

**Connect scan plutôt que SYN scan.** Le scanner ouvre une connexion TCP complète, comme `nmap -sT`. C'est plus visible dans les journaux de la cible qu'un SYN scan, mais cela marche sans droits administrateur.

**Des threads.** Le programme passe presque tout son temps à attendre le réseau. Python libère son verrou global (GIL) pendant ces attentes, donc des threads suffisent pour tester plusieurs ports en même temps.

**La bannière avant le numéro de port.** Rien n'empêche de lancer un serveur web sur le port 21. Le scanner écoute d'abord, puis envoie une requête HTTP si le service ne dit rien.

**Certificats TLS non vérifiés.** Un navigateur refuse un certificat expiré ou auto-signé. Un scanner doit au contraire s'y connecter pour pouvoir le signaler.

## Sécurité : la cible est hostile

Tout ce que le scanner affiche vient de la machine scannée, donc peut-être d'un attaquant. Un faux service peut envoyer ceci comme bannière :

```html
<script>alert('xss')</script>
```

Insérée telle quelle dans le rapport HTML, cette bannière s'exécuterait dans le navigateur de la personne qui le lit. Le scanner s'en protège à plusieurs niveaux :

- **rapport HTML** : échappement automatique de Jinja2, donc la balise s'affiche comme du texte ;
- **rapport Markdown** : HTML et caractères `|` échappés ;
- **terminal** : caractères de contrôle retirés, car une séquence ANSI peut modifier l'affichage ;
- **mémoire** : taille des réponses limitée.

Pour le vérifier, `evil_banner.py` lance ce faux service en local :

```bash
python3 evil_banner.py                        # dans un premier terminal
netscan 127.0.0.1 -p 9999 -o piege.html       # dans un second
```

## Mesures

Scan des ports 1 à 1024 de Metasploitable 2 depuis WSL 2, avec un délai de 1 s. Les 12 ports ouverts ont été trouvés à chaque fois.

| Workers | Mesure 1 | Mesure 2 |
|---|---|---|
| 1 | 11,3 s | 8,5 s |
| 10 | 1,7 s | 1,3 s |
| 100 | 1,7 s | 1,4 s |
| 500 | 1,5 s | 1,4 s |

Au-delà de 10 workers, le gain disparaît. À chaque scan, quelques ports ne répondent pas, et chacun coûte le délai complet : le scan ne peut donc pas durer moins d'une seconde, quel que soit le nombre de workers.

J'ai aussi comparé les résultats avec `nmap -sT -p 1-1024` : les 12 mêmes ports ouverts sont trouvés.

## Limites connues

- **Des ports peuvent être manqués.** Sur ma VM, quelques ports différents apparaissent `filtered` à chaque scan, alors qu'ils sont fermés : la réponse n'arrive pas à temps. J'ai même eu un scan qui ne trouvait que 8 ports ouverts sur 12. Nmap évite cela en renvoyant ses paquets, ce que Netscope ne fait pas encore.
- IPv4 et TCP uniquement.
- Le scan est facile à détecter par la cible.
- Peu de signatures par rapport à Nmap, et les services muets ne sont devinés que par leur numéro de port.

## Tests

```bash
pip install -e ".[dev]"
pytest
```

Les tests utilisent de faux services locaux : ils ne demandent ni machine virtuelle ni connexion Internet.

## Pistes d'évolution

- Tester une seconde fois les ports `filtered`
- Ajouter des enrichisseurs (SMTP, FTP)
- Comparer les versions trouvées à une base de vulnérabilités (CVE)
- Comparer deux rapports pour repérer les ports apparus ou disparus

## Licence

[MIT](LICENSE)
