# findreadablepy

Audit défensif des noms d’attributs LDAP renvoyés par Active Directory dans le
domaine par défaut ou dans un sous-arbre choisi. Le rapport compte les entrées par attribut et indique le
bit confidentiel du schéma (`searchFlags & 0x80`), les correspondances par nom
et les définitions de schéma manquantes.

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
findreadable -k dc01.example.com --ca-file ad-ca.pem

findreadable 'example.com/auditor@dc01.example.com' \
  --base-dn 'OU=Audit,DC=example,DC=com' --ca-file ad-ca.pem
```

`--dc-host` permet de donner le nom du contrôleur séparément. Tu peux
ajouter `--dc-ip` pour fixer l’adresse de connexion tout en conservant
le nom DNS pour Kerberos et la validation du certificat LDAPS.

```sh
findreadable -k --dc-host dc01.example.com --dc-ip 192.0.2.10 --ca-file ad-ca.pem
findreadable example.com/auditor --dc-host dc01.example.com --dc-ip 192.0.2.10
```

Sans `--base-dn`, l’audit utilise le `defaultNamingContext` annoncé par le
contrôleur de domaine. Indiquer `--base-dn` pour limiter la recherche à un sous-arbre.

Utiliser `-k` avec `-d` et `-u` pour obtenir les tickets Kerberos à partir
d’un compte. Le mot de passe est demandé de façon masquée si `-p` est omis.
Utiliser `--use-kcache` pour sélectionner explicitement le cache courant,
configurable avec `KRB5CCNAME`. La forme `-k DC` utilise aussi ce cache.

```sh
findreadable dc01.example.com -k -d EXAMPLE.COM -u auditor --ca-file ad-ca.pem
findreadable dc01.example.com --use-kcache --ca-file ad-ca.pem
```

Avec `--dc-host`, la forme `REALM/utilisateur:mot_de_passe` fonctionne
aussi. Le mot de passe peut alors apparaître dans les arguments du processus.
La saisie masquée évite cette exposition.

Le domaine fourni avec le compte doit être le realm Kerberos. La résolution
du KDC suit la configuration Kerberos du système (`KRB5_CONFIG`). `--dc-ip`
fixe l’adresse de connexion LDAP. Sans `-k`, le mode mot de passe utilise
un bind LDAP simple avec un UPN. LDAPS valide le certificat du contrôleur de domaine
avec les autorités système ou le fichier PEM fourni via `--ca-file`.

Les recherches du schéma et des objets sont paginées. La recherche d’objets
demande uniquement les noms des attributs avec `typesOnly=True`. Un nom
renvoyé ne prouve ni la réception d’une valeur ni une erreur de délégation.
L’absence d’un nom ne prouve pas que l’accès est interdit.


En Kerberos, `--insecure` permet d’utiliser LDAPS sans vérifier le certificat
du DC. La connexion reste chiffrée, mais le certificat n’authentifie plus
le serveur. Utiliser `--ca-file` pour vérifier le certificat avec la CA du labo.
