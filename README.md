# findreadablepy

Audit défensif des noms d’attributs LDAP renvoyés par Active Directory dans un
sous-arbre explicite. Le rapport compte les entrées par attribut et indique le
bit confidentiel du schéma (`searchFlags & 0x80`), les correspondances par nom
et les définitions de schéma manquantes.

## Installation

```sh
pipx install 'findreadablepy[kerberos] @ git+ssh://git@github.com/Goultarde/findreadablepy.git'
```

Pour un dépôt privé, Git doit disposer d’un accès au dépôt. Sur Debian ou
Ubuntu, l’extra Kerberos peut nécessiter `libkrb5-dev`, `python3-dev` et un
compilateur C. Pour une installation limitée au mot de passe, omettre
`[kerberos]`.

## Utilisation

```sh
findreadablepy -k dc01.example.com \
  --base-dn 'OU=Audit,DC=example,DC=com' --ca-file ad-ca.pem

findreadablepy 'example.com/auditor@dc01.example.com' \
  --base-dn 'OU=Audit,DC=example,DC=com' --ca-file ad-ca.pem
```

`-k` utilise le cache Kerberos courant, qui peut être sélectionné avec
`KRB5CCNAME`. Le mode mot de passe utilise un bind LDAP simple avec un UPN
et une saisie masquée. LDAPS valide le certificat du contrôleur de domaine
avec les autorités système ou le fichier PEM fourni via `--ca-file`.

Les recherches du schéma et des objets sont paginées. La recherche d’objets
demande uniquement les noms des attributs avec `typesOnly=True`. Un nom
renvoyé ne prouve ni la réception d’une valeur ni une erreur de délégation.
L’absence d’un nom ne prouve pas que l’accès est interdit.
