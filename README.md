# VIGIROK V5.0 — Centre de décision cyber (RC3)

Version candidate sur `v5-development`. Ne pas fusionner avec `main` avant validation. La version publique reste inchangée pendant les essais.

## Principes

Veille publique autonome, sans données personnelles ou institutionnelles, sans inventaire ni API d'IA externe. Les priorités publiques sont des priorités de revue, pas une évaluation du risque d'un système particulier. Le code et les données de veille sont publics. Ne jamais saisir de secrets ou de données sensibles dans le dépôt. Les favoris et listes de suivi restent dans le navigateur.

## Fonctionnalités

- 11 flux de vulnérabilités configurés : CERT-FR, CERT-EU, CISA KEV, NVD, MSRC, Cisco, Fortinet, Debian, Ubuntu, Red Hat et Gentoo. Deux flux de renseignement cyber CERT-FR/CERT-EU sont contrôlés séparément : ils ne constituent pas deux autorités supplémentaires et ne gonflent pas les comptes de CVE.
- CVE List et EPSS : enrichissement public, archive différentielle officielle bornée, si disponible, puis 300 requêtes CVE individuelles maximum par cycle, 80 % réservées aux CVE récentes lorsque les deux files sont pleines. Rattrapage des fiches de la semaine et des KEV historiques. Les critères CPE NVD et les liens étiquetés Patch sont comptés séparément des mesures publiées. Versions et statuts structurés, solutions/contournements si publiés. Pas de version corrigée inventée à partir d'une borne de version. Les informations manquantes sont signalées ; les textes CNA restent en langue originale.
- Le radar et le centre partagent les mêmes priorités et la même fenêtre 24 h ; la cohérence est contrôlée avant publication. Le radar compte les CVE distinctes et les CVE P1/P2 sans coefficient arbitraire. La complétude est le nombre de fiches réunissant les quatre champs documentaires mesurés, avec détail de chaque champ.
- P1 = présence dans KEV ; P2 = CVSS NVD ≥7 ou EPSS ≥10 % (seuil local expérimental) ; P3 = CVSS inférieur à 7 sans autre critère ; NQ = qualification insuffisante. Une source en panne n'est pas considérée comme preuve d'absence de menace. KEV signifie exploitation connue, pas la date de première exploitation.
- Comparaison sur deux collectes proches (≤6 h), avec sources pertinentes saines et schéma compatible. Le catalogue KEV complet est remplacé, non cumulé ; une contraction inhabituelle est mise en quarantaine. Les anciennes corrections de données ne sont pas annoncées comme de nouvelles inscriptions.
- Centre de décision avec index compact, fiches à la demande, filtre de technologies, export CSV, suivi local ; observatoire des publications stratégiques ; rapports PDF glissants sur 1, 7 et 30 jours. Les périodes demandées ne garantissent pas une collecte continue ni exhaustive. Les rapports stratégiques ne sont pas des comptages d'attaques.
- Traduction locale Argos, sans service d'IA externe. Le texte original reste disponible ; contrôle des identifiants CVE et de noms de logiciels connus. La traduction automatique n'est pas une garantie de qualité sémantique.
- Historique actif jusqu'à 90 jours, limité à 12 000 événements ; deux fichiers publics de mémoire persistante dans `vigirok-memory` en production. Les caches de collecte, traduction et enrichissement peuvent être évincés. Les anciens commits Git ne sont pas supprimés par la rétention logique ; surveiller la taille du dépôt.
- Notifications facultatives : CVSS ≥7 sur première observation récente, nouvelle inscription KEV, nouveaux bulletins CERT-FR, changements documentés. File publique dédupliquée, 25 alertes maximum par cycle, expiration des alertes en attente après 24 h. Aucune diffusion pendant les tests.

## Tests et déploiement

Les pushes sur `v5-development` lancent automatiquement les tests et la génération de `vigirok-preview`. Aucune écriture de mémoire de production, aucun envoi de notification, aucun déploiement Pages sur cette branche. Le workflow manuel reste disponible.

Tests : `python3 -m unittest -v test_v5`, `python3 anticipation.py --self-test`, `python3 persist_memory.py --self-test` (dépôt Git temporaire), `python3 browser_smoke.py` (ChromeDriver, site généré). Contrôles de cohérence index/fiches et des trois PDF dans Actions. Le test Chrome simule un viewport mobile ; il ne remplace pas un test sur un appareil réel.

Avant fusion : valider les journaux, les données collectées, l'enrichissement, les rapports et la continuité ; conserver une référence de sauvegarde de la V4.3. Après fusion autorisée, lancer ou vérifier une collecte `main` et les jobs collect/persist/deploy. GitHub Pages reste la plateforme de publication. Les permissions de production doivent permettre l'écriture de la branche de mémoire et Pages.

Pour ouvrir localement un artefact extrait : `python3 -m http.server 8000 --bind 127.0.0.1`, puis `http://127.0.0.1:8000/center.html`.

## Notifications : désactivées par défaut

En production uniquement, une activation explicite de la variable Actions `VIGIROK_NOTIFICATIONS_ENABLED=true` est nécessaire, en plus de secrets Actions `NTFY_TOPIC` et `NTFY_TOKEN`. Ne jamais les stocker dans Git. Choisir un topic protégé et vérifier les conditions tarifaires du fournisseur avant activation. Seuls des identifiants et libellés de veille publique sont envoyés ; aucun inventaire, aucune préférence. La file limite les pertes lors d'un échec réseau, mais une interruption entre livraison et sauvegarde peut entraîner une répétition. Aucun envoi réel n'est validé tant que cette option reste désactivée.

## Sources et limites

- CVE List : https://github.com/CVEProject/cvelistV5 ; conditions : https://www.cve.org/Legal/TermsOfUse
- NVD : https://nvd.nist.gov/ ; CISA KEV : https://www.cisa.gov/known-exploited-vulnerabilities-catalog ; EPSS : https://www.first.org/epss/
- Red Hat : https://access.redhat.com/security/data (CC BY 4.0, attribution Red Hat et lien d'origine) ; Gentoo : https://security.gentoo.org/subscribe
- CERT-FR : https://cert.cyber.gouv.fr/flux-rss ; CERT-EU : https://cert.europa.eu/publications
- Autres sources : `collect.py`. Les documents restent soumis aux droits de leurs éditeurs ; vérifier les conditions de redistribution avant une diffusion élargie. VIGIROK ne prétend à aucune affiliation.
- GitHub Actions/Pages : https://docs.github.com/actions ; ntfy : https://docs.ntfy.sh/publish/

La gratuité dépend des quotas et conditions de ces services. Le projet ne garantit ni couverture exhaustive des menaces, ni prédiction des attaques, ni analyse d'un SI. Le statut réel des sources et la qualité des données sont affichés dans l'auto-audit. Les notifications réelles et la persistance sur GitHub en production restent à valider avec les autorisations appropriées.
