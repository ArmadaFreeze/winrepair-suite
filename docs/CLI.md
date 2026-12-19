# Guide de la CLI `winclean`

Toutes les operations de diagnostic sont en lecture seule. L'execution d'un plan
exige le drapeau `--approve` et une console administrateur.

Les chemins de fichiers et de dossiers fournis a la CLI sont resolus en chemins
locaux absolus avant tout acces, creation de dossier ou execution. Les chemins
UNC, d'appareil et les traversees (`..`) sont refuses. Le dossier de rapports de
`repair` est valide avant toute action afin qu'aucune reparation ne soit lancee
si le rapport ne peut pas etre ecrit.

## Commandes

### `winclean info [--json]`

Affiche produit, edition, version/build/UBR, architecture, langue, dossier Windows,
espace libre, memoire, privileges et etat de redemarrage.

### `winclean scan [--deep] [--drivers] [--out <dossier>]`

Scan en lecture seule. Produit `winclean-scan-<horodatage>.json` et `.html`
dans le dossier de sortie (defaut : `reports`).

- `--deep` : ajoute `DISM /ScanHealth` (plus long).
- `--drivers` : ajoute l'inventaire `pnputil /enum-drivers`.

Controles effectues :
1. espace libre (< 2 Gio = anomalie haute) ;
2. redemarrage en attente ;
3. privileges administrateur ;
4. sante du magasin de composants (`DISM /CheckHealth`) ;
5. audit registre R0 (regles documentees) ;
6. inventaire pilotes (si `--drivers`), sans aucune suppression.

### `winclean residues [--json]`

Inventorie sans modification les fichiers temporaires utilisateur, le dossier
`Windows\Temp`, le cache de telechargement Windows Update et `Windows.old`.
La sortie donne seulement le chemin racine, le nombre de fichiers et la taille
cumulee : aucun nom de fichier n'est collecte ni supprime. Les liens sont ignores
pour ne pas parcourir une cible externe. Les erreurs d'acces sont remontees, et
un dossier depassant 100 000 elements provoque un refus explicite plutot qu'un
rapport partiel. Cette commande ne decide pas qu'un pilote est inutilise ; pour
les pilotes, utiliser `winclean drivers list` (audit sans suppression).

Avec `--json`, produit le meme inventaire structure en JSON.

### `winclean plan --input <rapport.json> [--source <dossier>] [--out <plan.json>]`

Construit un plan minimal a partir du rapport. `--source` exige un manifeste
`winclean-source.json` valide contre le systeme courant (edition, architecture,
build, langue, signature) sinon le plan est refuse. Le chemin de source doit
etre local et absolu. Lorsque `sha256` est renseigne (64 caracteres
hexadecimaux), l'empreinte du fichier source est comparee avant d'accepter la
source ; laisser `null` pour ne pas fournir d'empreinte.

Exemple de manifeste de source :

```json
{
  "path": "E:\\sources\\install.wim",
  "edition": "Pro",
  "architecture": "x64",
  "build": 22631,
  "ubr": 3000,
  "language": "fr-FR",
  "sha256": null,
  "signature_verified": true,
  "official_microsoft": true
}
```

### `winclean repair --plan <plan.json> --approve [--dry-run] [--backup-dir <dossier>] [--journal-dir <dossier>] [--report-dir <dossier>]`

Execute le plan approuve :
- cree une transaction dans `journal/` (defaut, surcharge par `--journal-dir`) ;
- exporte pilotes et/ou cles de registre dans `backups/` (defaut, surcharge par `--backup-dir`) ;
- execute DISM/SFC/PnPUtil/reg avec arguments separes ;
- enregistre chaque etape et sa sortie complete ;
- relance un scan de verification et ecrit un rapport avant/apres dans `reports/`
  (defaut, surcharge par `--report-dir`).

Les dossiers de sauvegarde et de journal sont resolus puis valides comme chemins
locaux absolus : UNC, appareils, traversee et noms reserves sont refuses.

Sans `--approve`, la commande s'arrete avec un message explicite. `--dry-run`
affiche le plan sans rien executer.

Refus automatiques : redemarrage en attente, espace libre < 2 Gio, privileges
insuffisants, action de suppression, correction automatique de registre non validee.

### `winclean export-html --input <scan.json|rapport.json> --out <fichier.html>`

Convertit un rapport JSON en HTML lisible.

### `winclean history [--journal-dir <dossier>]`

Liste les transactions : id, statut, date, nombre d'etapes, capacite de rollback.

### `winclean recover [--journal-dir <dossier>]`

Marque les transactions restees `Running` comme `Interrupted` et indique les etapes
deja effectuees avant reprise manuelle.

### `winclean sources verify <fichier.json>`

Compare un manifeste de source au systeme courant et affiche `compatible`,
`diagnostic_only` ou `rejected` avec les raisons.

### `winclean sources hash <image.iso|wim>`

Calcule le SHA-256 d'une image (lecture seule, par blocs de 1 Mio).

### `winclean drivers list` / `winclean drivers export <dossier absolu>`

Liste les packages de pilotes avec leur categorie de protection, ou les exporte
vers un dossier absolu verifie.

### `winclean registry audit` / `winclean registry export <cle> <fichier.reg>`

Audit des regles documentees + inventaire des ruches ; export/sauvegarde d'une cle.

### `winclean update verify --manifest <manifest.json> --artifact <fichier.msi|exe> --publisher-thumbprint <SHA1>`

Verifie une mise a jour locale avant installation :

- valide le manifeste JSON de schema v1 (horodatage RFC 3339, nom d'artefact
  simple, SHA-256 et empreinte d'editeur bien formes) ;
- compare l'empreinte SHA-256 de l'artefact ;
- sur Windows, exige une signature Authenticode valide ;
- exige que l'empreinte du signataire corresponde a celle de l'editeur acceptee ;
- refuse toute divergence entre le manifeste et l'empreinte configuree.

Le manifeste et l'artefact doivent etre des fichiers locaux ; les chemins
relatifs sont resolus depuis le dossier courant, les chemins UNC et les
traversees sont refuses.

L'option `--publisher-thumbprint` peut etre omise si le binaire a ete compile avec
la variable `WINCLEAN_PUBLISHER_THUMBPRINT`, qui fournit l'ancre integree a la
release. Lorsqu'une ancre est integree, fournir une empreinte sur la ligne de
commande ne peut pas la remplacer : toute valeur differente est refusee.

### `winclean update download --manifest-url <URL HTTPS> --artifact-url <URL HTTPS> --out <dossier> --approve`

Telecharge dans un dossier local le manifeste puis l'artefact, puis effectue les
memes controles SHA-256 et Authenticode. Les URL doivent utiliser HTTPS, sans
identifiants integres, antislash, caractere de controle, hote ou port invalide.
`--approve` est obligatoire avant toute connexion ou creation de dossier. Le
dossier de sortie est resolu en chemin local absolu ; UNC, appareils et
traversee sont refuses. Cette commande ne lance aucune installation.

### `winclean update install --manifest <manifest.json> --artifact <artefact.msi> --approve`

Verifie une seconde fois le manifeste, le SHA-256 et la signature Authenticode,
refuse toute extension autre que `.msi`, puis lance `msiexec /i ... /norestart`.
Le manifeste et l'artefact doivent etre des fichiers locaux. Sans `--approve`,
l'installation est refusee.

La commande ne telecharge ni n'installe automatiquement l'artefact.

## Codes de sortie

- `0` : succes.
- `1` : erreur, refus de politique ou consentement manquant.
