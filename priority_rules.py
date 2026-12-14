"""Transparent public review priorities, not organizational risk scores."""
ORDER=('P1','P2','NQ','P3')

def classify(kev,score,epss):
    if kev: return 'P1','Présence dans le catalogue CISA KEV ; exploitation connue.'
    if score is not None and score>=9: return 'P2','CVSS NVD critique (≥ 9).'
    if score is not None and score>=7: return 'P2','CVSS NVD élevé (≥ 7).'
    if epss is not None and epss>=.1: return 'P2','EPSS ≥ 10 % : probabilité estimée, seuil local de vigilance, pas une preuve.'
    if score is None: return 'NQ','Gravité à qualifier : aucun score CVSS NVD disponible ; vérifier les avis.'
    return 'P3','CVSS inférieur à 7 sans autre critère de priorité détecté.'
