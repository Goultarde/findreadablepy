# findreadablepy

Audit défensif des noms d’attributs LDAP renvoyés par Active Directory dans le
domaine par défaut ou dans un sous-arbre choisi. Le rapport liste les attributs
renvoyés dont le bit confidentiel du schéma est activé (`searchFlags & 0x80`)
et compte les entrées par attribut.

## Installation

```sh
pipx install 'findreadablepy[kerberos] @ git+https://github.com/Goultarde/findreadablepy.git'
```

Sur Debian ou
Ubuntu, l’extra Kerberos peut nécessiter `libkrb5-dev`, `python3-dev` et un
compilateur C. Pour une installation limitée au mot de passe, omettre
`[kerberos]`.

## Utilisation

```sh
findreadable -k dc01.example.com

findreadable 'example.com/auditor@dc01.example.com' \
  --base-dn 'OU=Audit,DC=example,DC=com' --ca-file ad-ca.pem
```

`--dc-host` permet de donner le nom du contrôleur séparément. Tu peux
ajouter `--dc-ip` pour fixer l’adresse de connexion tout en conservant
le nom DNS pour Kerberos et la validation du certificat LDAPS.

```sh
findreadable -k --dc-host dc01.example.com --dc-ip 192.0.2.10
findreadable example.com/auditor --dc-host dc01.example.com --dc-ip 192.0.2.10
```

Sans `--base-dn`, l’audit utilise le `defaultNamingContext` annoncé par le
contrôleur de domaine. Indiquer `--base-dn` pour limiter la recherche à un sous-arbre.

Utiliser `-k` avec `-u` pour obtenir les tickets Kerberos à partir d’un
compte. Avec le transport Kerberos par défaut, si `-d` est omis, le domaine
est déduit du `defaultNamingContext` du RootDSE avant l’authentification.
Si le DC ne publie pas cette information, préciser le realm avec `-d`. Le mot de passe est demandé de façon masquée si `-p` est omis.
Utiliser `--use-kcache` pour sélectionner explicitement le cache courant,
configurable avec `KRB5CCNAME`. La forme `-k DC` utilise aussi ce cache.

```sh
findreadable dc01.example.com -k -u auditor
findreadable dc01.example.com --use-kcache
```

Avec `--dc-host`, la forme `REALM/utilisateur:mot_de_passe` fonctionne
aussi. Le mot de passe peut alors apparaître dans les arguments du processus.
La saisie masquée évite cette exposition.

En Kerberos, le transport par défaut utilise Impacket et essaie LDAP sur
389 avec signature et chiffrement GSSAPI. Si le DC répond
`strongerAuthRequired`, il réessaie en LDAPS sur 636 selon le comportement
d’Impacket, qui ne vérifie pas la chaîne du certificat serveur. Le realm
Kerberos vient du compte ou du cache. `--kdc-host` permet de choisir le KDC,
et `--dc-ip` fixe l’adresse de connexion LDAP. Pour le cache, renseigner
`KRB5CCNAME` avec un chemin de fichier, éventuellement préfixé par `FILE:`.

Avec `--ca-file`, Kerberos utilise directement LDAPS avec validation du
certificat et la configuration Kerberos du système. Le bind simple utilise
toujours LDAPS avec validation via les autorités système ou `--ca-file`.

Les recherches du schéma et des objets sont paginées. La recherche d’objets
demande uniquement les noms des attributs avec `typesOnly=True`. Un nom
renvoyé ne prouve ni la réception d’une valeur ni une erreur de délégation.
L’absence d’un nom ne prouve pas que l’accès est interdit.


`--dns-server IP` résout le nom du DC avec le serveur DNS indiqué.
`--dc-ip` reste prioritaire pour la connexion LDAP. Avec Impacket, le KDC
utilise cette adresse de connexion par défaut ou l’adresse du nom fourni
avec `--kdc-host`, résolu par le même serveur DNS.

`--show-accounts` affiche les DN des comptes et ordinateurs sous chaque
attribut signalé. Sans cette option, le rapport affiche les compteurs.
Le terminal affiche le tableau en couleur. `NO_COLOR=1` désactive les couleurs.

```sh
findreadable dc01.example.com -k -u auditor --dns-server 192.0.2.53 --show-accounts
```
