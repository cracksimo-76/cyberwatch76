# VIGIROK — V4.3 — Intelligence décisionnelle

Tableau de bord indépendant de veille cyber publique, installable sur Android depuis Chrome. Aucun serveur personnel ni Python à installer sur le téléphone. GitHub Actions collecte les données chaque heure (minute 17, UTC), GitHub Pages publie le tableau de bord. Aucun compte GitHub n'est requis pour consulter le site public une fois déployé.

## Mise en ligne (à faire une seule fois, de préférence sur PC)

1. Créez un compte sur https://github.com/ si nécessaire. Sur https://github.com/new, créez un dépôt **public** nommé `vigirok`, avec une branche `main` (cochez Add a README file).
2. Décompressez l'archive. Dans le dépôt, onglet **Code**, choisissez **Add file > Upload files**. Glissez le dossier `site` (avec ses sous-dossiers) ainsi que `collect.py`, `anticipation.py`, `translate_fr.py` et `README.md`. Validez avec **Commit changes**. Vérifiez que `site/index.html`, `site/app.js`, `site/sw.js`, `site/manifest.webmanifest`, `site/data.json`, `site/icons/icon-192.png`, `site/icons/icon-512.png` et les trois scripts Python apparaissent aux bons emplacements. Si l'interface d'envoi ne conserve pas les sous-dossiers, utilisez GitHub Desktop (voir ci-dessous).
3. Dans **Code > Add file > Create new file**, saisissez le nom complet `.github/workflows/veille.yml` (les dossiers sont créés automatiquement). Ouvrez le fichier du même nom fourni dans l'archive avec un éditeur texte, copiez tout son contenu dans GitHub, puis **Commit changes**. Ne copiez pas le ZIP lui-même dans le dépôt. Si vous avez déjà importé ce fichier avec GitHub Desktop, sautez cette étape.
4. Allez dans **Settings > Pages**, rubrique **Build and deployment**, choisissez **GitHub Actions** comme Source. Dans **Settings > Actions > General**, vérifiez que les actions GitHub officielles sont autorisées.
5. Dans l'onglet **Actions**, sélectionnez **VIGIROK - Collecte et publication**, puis **Run workflow > Run workflow** sur `main`. Si GitHub demande d'activer les workflows, faites-le. Ouvrez le run et contrôlez que les deux jobs `collect` et `deploy` sont verts. Les logs indiquent les éventuelles sources en échec.
6. Dans **Settings > Pages**, ouvrez le lien du site publié. L'adresse est généralement `https://VOTRE-IDENTIFIANT.github.io/vigirok/` (remplacez VOTRE-IDENTIFIANT par votre identifiant réel). La collecte démarre automatiquement aux prochaines exécutions programmées.

### Variante avec GitHub Desktop

Installez https://desktop.github.com/, clonez le dépôt vide initialisé sur votre ordinateur, copiez le **contenu** de l'archive à la racine du dossier cloné (y compris `.github`), puis faites Commit to main et Push origin. Reprenez à l'étape 4. Le dépôt ne doit pas contenir un dossier parent supplémentaire.

## Installation sur Samsung

Ouvrez l'adresse HTTPS du site publié dans Google Chrome. Menu ⋮ > Ajouter à l'écran d'accueil > Installer (ou Installer l'application, selon la version). Un bouton Installer peut également s'afficher dans VIGIROK. L'icône apparaîtra sur l'écran d'accueil. Si Chrome propose uniquement un raccourci, celui-ci reste utilisable. L'application n'est pas distribuée sous forme APK. Le téléphone doit être connecté à Internet pour les nouvelles alertes.

## Nouveautés V4.3

Quatre flux publics supplémentaires : Cisco PSIRT, Fortinet PSIRT, Debian Security, Ubuntu Security. Les sources sont configurées et leur disponibilité doit être contrôlée lors de chaque collecte. Le plan de référence compte désormais 16 sources, dont 9 configurées. Les comparaisons de tendance attendent un historique valide sur ce nouveau périmètre. Les anciens caches et l’historique des aggravations restent compatibles. Les scores CVSS du bulletin restent fondés sur NVD et ne sont pas déduits des titres des nouveaux flux.

## Fonctionnement

- CERT-FR (RSS général), CERT-EU (avis RSS), Microsoft MSRC (RSS), CISA KEV (JSON, miroir officiel GitHub en secours), NIST NVD (API CVE, dernières modifications sur 3 jours avec pagination plafonnée à 6000 résultats par collecte).
- Historique progressif de 30 jours pour les publications collectées ; catalogue KEV complet. Le cache GitHub conserve les données précédentes tant qu'il reste disponible. Sa perte peut réduire l'historique. Une première collecte ne reconstitue pas 30 jours d'avis.
- Rapprochement par CVE, exploitation confirmée via KEV/NVD, score CVSS disponible via NVD, filtres, favoris locaux et export CSV. Les publications distinctes d'une même CVE restent visibles. Les dates NVD désignent la dernière modification, celles du KEV l'ajout au catalogue.
- Le bouton Recharger les alertes télécharge la dernière publication GitHub ; il ne déclenche pas une collecte serveur. Le site ouvert vérifie toutes les 5 minutes. Les collectes peuvent échouer, être retardées ou manquer certaines publications. Les sources en échec et les données de plus de 3 heures sont signalées ; aucune fausse donnée n'est fournie avant la première collecte.
- Interface en français et traduction automatique progressive avec Argos Translate ; conservation des textes originaux. Les correspondances de technologies reposent sur des mots-clés, pas sur un inventaire réel. Les scores inconnus ne sont pas inventés. Radar V4.3, bulletin glissant 24 h, EPSS FIRST, contrôle de couverture, divergences CVSS et historique observé. Les seuils restent expérimentaux. Pas de notifications push ni de gestion des correctifs dans cette version.

## Hébergement gratuit et limites

GitHub Pages et les runners standard GitHub Actions sont utilisables gratuitement dans un dépôt public selon les conditions de GitHub. Les tâches planifiées peuvent être retardées et désactivées automatiquement après 60 jours sans activité dans le dépôt : vérifiez l'état de la collecte et réactivez le workflow si nécessaire. GitHub peut modifier ses quotas ou conditions. Les sources et le site sont publics : n'ajoutez ni inventaire, ni identifiants, ni données internes ou sensibles de quelque organisation que ce soit. Les favoris sont stockés localement dans le navigateur, sans synchronisation. Les données publiées sont en lecture seule. Pas de garantie de disponibilité ou d'exhaustivité, ni homologation de sécurité.

Documentation :
- https://docs.github.com/fr/pages/getting-started-with-github-pages/configuring-a-publishing-source-for-your-github-pages-site
- https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows#schedule
- https://cert.cyber.gouv.fr/flux-rss
- https://nvd.nist.gov/developers/vulnerabilities
- https://www.cisa.gov/known-exploited-vulnerabilities-catalog

## Test local (facultatif, sur PC)

Avec Python 3 installé, depuis le dossier décompressé : `python collect.py` pour collecter les données, puis `python -m http.server 8080 --bind 127.0.0.1 --directory site` et ouvrir http://127.0.0.1:8080/. Les tests locaux de parsing et de syntaxe sont effectués sur données fictives ; le fonctionnement des flux distants et du déploiement doit être validé au premier run GitHub.
