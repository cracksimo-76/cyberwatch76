# VIGIROK V5.0 RC2 — Version candidate

**Ne pas fusionner avec main avant validation.**

Correctif RC2 : 80 % du budget CVE réservé aux publications récentes si les deux files sont pleines ; références complémentaires RHSA/GLSA avec provenance et rotation ; normalisation des identifiants NVD/KEV ; glossaire réseau prudent ; index compact et détails par lots de 40 chargés à la demande ; rapports décisionnels ; contrôle de cohérence des fichiers produits.

Limites : les versions corrigées ne sont pas déduites d'un statut `unaffected`. Les références et solutions disponibles restent celles publiées par les autorités ; l'enrichissement ne garantit pas des correctifs pour chaque CVE. Les nouveaux accès RHSA/GLSA et la traduction réelle doivent être validés dans Actions. Le moteur de notification et la branche de mémoire en production restent à tester. Les 90 jours sont une limite de l'historique actif, pas une suppression des commits Git anciens. La recherche CVE du centre porte sur l'identifiant, le titre, les catégories et les produits indexés, pas sur l'intégralité des descriptions. Les rapports glissants ne garantissent pas 30 jours de collecte continue.

Le ZIP RC2 contient seulement les fichiers à remplacer. Voir LIRE-MOI.txt.

---

# VIGIROK 5.0 — Centre de décision cyber

**Version candidate à valider sur une branche dédiée.** Veille publique indépendante, sans inventaire ni données personnelles/institutionnelles, sans API d’IA externe. La V4.3 reste accessible tant que `main` n'est pas modifiée.

## Installation sans risque sur GitHub

1. Dans le dépôt existant, créer `v5-development` à partir de `main` (sélecteur de branche). Ne pas créer de nouveau dépôt.
2. Dans cette branche uniquement, importer les fichiers Python à la racine (`collect.py`, `anticipation.py`, `translate_fr.py`, `center.py`, `enrich.py`, `reports.py`, `notify.py`, `test_v5.py`) ainsi que `README.md`. Ne pas importer le guide en dehors du dépôt si inutile.
3. Dans `site/`, remplacer `index.html`, `app.js`, `sw.js`, `manifest.webmanifest`, ajouter `center.html`, `center.css`, `center.js`. Conserver `data.json` existant. Dans `site/icons/`, remplacer les deux PNG.
4. Dans `.github/workflows/veille.yml`, sur `v5-development`, remplacer intégralement le code par celui de l'archive. Vérifier la branche avant le commit.
5. Actions → VIGIROK - Collecte et publication → Run workflow → `v5-development`. Sur cette branche, **collect** doit être vert ; **persist** et **deploy** sont volontairement ignorés. L'artefact `vigirok-preview` est le site complet de test. Ne pas lancer les anciens runs.
6. Télécharger l'artefact, extraire, ouvrir un terminal dans le dossier contenant `center.html`, exécuter `python -m http.server 8000 --bind 127.0.0.1`, puis ouvrir `http://127.0.0.1:8000/center.html`. Si Python indisponible, vérifier a minima les logs et PDF. Ne pas ouvrir les HTML en `file://` : le navigateur peut bloquer les JSON.
7. Vérifier la synthèse, la liste des CVE, la recherche, les priorités, les références CNA, l'audit, les rapports et la continuité sur au moins deux collectes. Ne fusionner dans `main` qu'après validation. Créer un tag ou une branche de sauvegarde V4.3 avant fusion. Les workflows de production doivent rester configurés dans GitHub Pages.
8. Après fusion et validation du run `main`, ouvrir `/center.html` sous l'adresse GitHub Pages habituelle. Le manifeste pointe vers ce centre. Le tableau des publications et le radar détaillé restent accessibles.

## Ce que fait réellement la V5

- 11 flux configurés : les 9 historiques + Red Hat et Gentoo. CVE List et EPSS sont des canaux d'enrichissement distincts, pas des flux supplémentaires comptés dans la disponibilité. Les 2 nouveaux flux doivent être testés sur GitHub. Une source vide est signalée par le contrôle existant, même si un flux d'avis peut légitimement être vide.
- Regroupement par CVE, score direct NVD uniquement, présence dans KEV, EPSS frais uniquement. P1 = KEV ; P2 = CVSS ≥ 7 ou EPSS ≥ 10 % (seuil local expérimental) ; P3 = score inférieur à 7 sans autre critère ; NQ = qualification insuffisante. P1–P3 désignent la priorité de revue publique, pas une échéance de correction ni un risque organisationnel.
- Les fiches CVE List officielles documentent les versions avec leurs statuts exacts, les solutions et contournements lorsqu'ils sont publiés, et les références. Pas de déduction automatique de version corrigée à partir d'une borne `lessThan`. 60 nouvelles/anciennes fiches à rafraîchir par cycle au maximum ; priorité aux fiches P1/P2 et récentes. L'enrichissement peut rester incomplet. Les configurations CPE NVD sont conservées sous forme brute avec leurs conditions logiques. Les contenus CNA restent en langue originale.
- Traductions locales Argos, priorité aux alertes importantes, cache de traductions, texte original conservé. Le taux de traduction ne garantit pas la qualité sémantique. Les traductions ne remplacent pas les avis officiels.
- Mémoire : observations horaires et changements, rétention logique 90 jours, événements plafonnés à 12 000. Comparaison uniquement si deux cycles sont proches (≤6 h) et sources pertinentes disponibles. Pas de preuve d'absence de menace. Les événements précédant la V5 restent visibles dans le radar historique V4.3 sous réserve de récupération du cache initial. Ils ne sont pas inventés dans la nouvelle mémoire.
- La branche `vigirok-memory` est créée automatiquement en production par le job `persist`, uniquement pour deux fichiers publics de mémoire. Aucun cache de traductions, inventaire ni secret n'y est publié. Le job exige `contents: write` pour cette branche. Si les règles du dépôt bloquent ce droit, la publication échoue volontairement. Les commits historiques ne sont pas purgés automatiquement : surveiller la taille du dépôt et planifier une compaction contrôlée. Les caches des collectes et traductions restent soumis à l'éviction GitHub.
- Rapports PDF glissants (1, 7 et 30 jours) produits chaque cycle ; ils couvrent les données effectivement présentes, non un historique exhaustif. Export CSV et impression de la synthèse. Rapports non envoyés automatiquement par email.
- Favoris et cases de suivi stockés localement dans le navigateur, sans synchronisation ni envoi. Ne jamais saisir de données sensibles dans ce projet public. Effacer les données du navigateur supprime ces préférences.
- Notifications ntfy **désactivées par défaut**. Pour activer, configurer un topic protégé et un jeton dans Settings → Secrets and variables → Actions : `NTFY_TOPIC` (identifiant aléatoire ≥20 caractères) et `NTFY_TOKEN` (jeton). Ne pas les mettre dans les fichiers ni utiliser de topic public pour des informations privées. Seules des CVE publiques sont transmises ; aucune préférence/inventaire. Les notifications ne fonctionnent qu'en production. Le service peut exiger une offre ou configuration particulière pour les topics protégés, à vérifier ; gratuité non garantie. Déduplication de 90 jours, lot max 25/cycle, les erreurs réseau ne révèlent pas les secrets. Après une interruption entre envoi et sauvegarde, une répétition reste possible. Première activation : notifications sur les CVE critiques/KEV des dernières 24 heures.

## Sources et licences

- CVE List : https://github.com/CVEProject/cvelistV5 (conditions d'utilisation : https://www.cve.org/Legal/TermsOfUse)
- NVD : https://nvd.nist.gov/ ; CISA KEV : https://www.cisa.gov/known-exploited-vulnerabilities-catalog ; EPSS : https://www.first.org/epss/
- Red Hat : https://access.redhat.com/security/data (CC BY 4.0, attribution Red Hat et liens d'origine) ; Gentoo : https://security.gentoo.org/subscribe (avis et liens d'origine).
- Les autres sources et leurs liens sont conservés dans `collect.py`. Le contenu des éditeurs reste soumis à leurs propres conditions ; vérifier les droits de redistribution avant une diffusion élargie. VIGIROK ne prétend à aucune affiliation.
- ntfy : https://docs.ntfy.sh/publish/ ; GitHub Actions/Pages : https://docs.github.com/actions

## Tests et limites

`python -m unittest -v test_v5`, `python anticipation.py --self-test`, `node --check site/center.js` et `node --check site/sw.js`. Les tests utilisent des fixtures fictives et ne lancent pas les appels réseau. Les tests de production GitHub et la compatibilité réelle des sources, du stockage, des notifications et de l'installation mobile restent à effectuer. Le support générique CSAF/VEX/OSV, 16 flux autonomes, une traduction exhaustive et une prédiction des attaques ne font pas partie des fonctions validées de cette version candidate. Ne jamais interpréter les données publiques comme une analyse de votre SI.
