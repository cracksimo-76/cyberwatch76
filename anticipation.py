#!/usr/bin/env python3
"""CyberWatch 76 V4 — analyse des seules publications publiques, sans IA externe."""
import collections, csv, datetime as dt, gzip, html, io, json, math, os, re, statistics, sys, urllib.request
from pathlib import Path
from urllib.parse import urlparse
from zoneinfo import ZoneInfo
ROOT=Path(__file__).resolve().parent
CACHE=ROOT/'.cache'/'anticipation-v1.json'
SITE=ROOT/'site'
UTC=dt.timezone.utc
PARIS=ZoneInfo('Europe/Paris')
CVE=re.compile(r'CVE-\d{4}-\d{4,}',re.I)
EPSS_URL='https://epss.empiricalsecurity.com/epss_scores-current.csv.gz'
CORE=('CERT-FR','CISA – KEV','NIST – NVD','Microsoft – MSRC','CERT-EU')

def stamp(s):
    try:
        d=dt.datetime.fromisoformat(str(s).replace('Z','+00:00'))
        return (d if d.tzinfo else d.replace(tzinfo=UTC)).astimezone(UTC)
    except (ValueError,TypeError): return None

def number(x, maximum=10):
    if isinstance(x,bool): return None
    try: v=float(x)
    except (ValueError,TypeError): return None
    return v if math.isfinite(v) and 0<=v<=maximum else None

def save(path,obj):
    path.parent.mkdir(parents=True,exist_ok=True)
    t=path.with_suffix('.tmp'); t.write_text(json.dumps(obj,ensure_ascii=False,separators=(',',':')),encoding='utf-8'); os.replace(t,path)

def load(path,default):
    try:
        v=json.loads(path.read_text(encoding='utf-8')); return v if isinstance(v,dict) else default
    except (OSError,ValueError): return default

def esc(s): return html.escape('' if s is None else str(s),quote=True)
def local(s):
    d=stamp(s); return d.astimezone(PARIS).strftime('%d/%m/%Y %H:%M') if d else 'Non renseignée'
def pct(v): return 'N/D' if v is None else f'{100*v:.1f} %'.replace('.',',')
def score(v): return 'N/D' if v is None else f'{v:.1f}'.replace('.',',')
def link(url,label):
    try:
        p=urlparse(str(url)); ok=p.scheme=='https' and bool(p.hostname) and not p.username and not p.password
    except ValueError: ok=False
    return f'<a href="{esc(url)}" target="_blank" rel="noopener noreferrer">{esc(label)}</a>' if ok else esc(label)

def fetch_epss(ids,old,now):
    # Daily public CSV; cache only today's values for currently known public CVEs.
    day=now.date().isoformat(); prev=old.get('epss',{})
    if prev.get('ok') and prev.get('attempt')==day and ids.issubset(set(prev.get('queried',[]))): return prev
    try:
        req=urllib.request.Request(EPSS_URL,headers={'User-Agent':'CyberWatch76/4 public EPSS reader'})
        with urllib.request.urlopen(req,timeout=35) as f: raw=f.read(40_000_001)
        if len(raw)>40_000_000: raise ValueError('CSV too large')
        with gzip.GzipFile(fileobj=io.BytesIO(raw)) as z:
            with io.TextIOWrapper(z,encoding='utf-8-sig',newline='') as stream:
                first=stream.readline(); m=re.search(r'(\d{4}-\d{2}-\d{2})',first)
                if first.startswith('#'):
                    if not m: raise ValueError('Date EPSS inconnue')
                    published=m.group(1); reader=csv.DictReader(stream)
                else: raise ValueError('Métadonnées EPSS absentes')
                d=dt.date.fromisoformat(published)
                if d>now.date() or (now.date()-d).days>3: raise ValueError('CSV EPSS périmé')
                if not {'cve','epss'}.issubset(reader.fieldnames or []): raise ValueError('Schéma EPSS')
                values={}; n=0
                for r in reader:
                    n+=1
                    if n>2_000_000: raise ValueError('CSV EPSS trop long')
                    if r['cve'] in ids:
                        v=number(r['epss'],1)
                        if v is not None: values[r['cve']]=v
                if n<1000: raise ValueError('CSV EPSS incomplet')
        return {'attempt':day,'date':published,'values':values,'queried':sorted(ids),'ok':True}
    except Exception as e:
        print('EPSS indisponible :',type(e).__name__)
        return {**prev,'attempt':day,'queried':sorted(ids),'ok':False}

def health(data,now,old):
    configured=list(dict.fromkeys([*CORE,*data.get('configured',[])])); out=[]
    for name in configured:
        s=data.get('sources',{}).get(name,{}) or {}; t=stamp(s.get('time'))
        age=(now-t).total_seconds()/3600 if t else None
        if s.get('ok') is not True: status='Indisponible'
        elif age is None or age>3 or age<-.1: status='Collecte ancienne'
        elif s.get('warning'): status='Partielle'
        elif s.get('count')==0: status='Vide — à vérifier'
        elif not isinstance(s.get('count'),int) or s.get('count',0)<0: status='Volume inconnu'
        else: status='Collecte déclarée OK'
        warning=s.get('warning','')
        past=old.get('volumes',{}).get(name,[])
        if status=='Collecte déclarée OK' and len(past)>=5:
            med=statistics.median(past[-24:])
            if med>=4 and (s['count']<med/4 or s['count']>med*4):
                status='Volume atypique — à vérifier'; warning=f'Volume {s["count"]}, médiane des collectes précédentes {med:g}.'
        out.append({'name':name,'status':status,'time':s.get('time'),'count':s.get('count'),'warning':warning})
    return out

def build(data,old,now,epss,tests_ok=True):
    rows=[r for r in data.get('items',[]) if isinstance(r,dict)]
    h=health(data,now,old); good={s['name'] for s in h if s['status']=='Collecte déclarée OK'}
    cutoff=now-dt.timedelta(days=1); week=now-dt.timedelta(days=7); before=now-dt.timedelta(days=14)
    groups={}; bulletins=[]; signals=[]; divergences=[]; events=[]
    # The upstream collector propagates scores/exploitation across CVEs. Only use direct,
    # single-CVE NVD scores and CISA KEV rows as evidence; never infer non-exploitation.
    for r in rows:
        ids=sorted({str(c).upper() for c in r.get('cves',[]) if CVE.fullmatch(str(c))})
        src=r.get('source',''); date=stamp(r.get('date')); pub=stamp(r.get('published'))
        for c in ids:
            g=groups.setdefault(c,{'cve':c,'rows':[],'scores':[],'metrics':[],'kev':False,'kev_date':None,'tech':set(),'sources':set(),'published':None,'latest':None})
            g['rows'].append(r); g['sources'].add(src); g['tech'].update(r.get('tech') or [])
            if date and date<=now+dt.timedelta(minutes=5) and (not g['latest'] or date>g['latest']): g['latest']=date
            if src=='NIST – NVD' and len(ids)==1:
                v=number(r.get('score'))
                if v is not None: g['scores'].append(v)
                g['metrics'].extend(m for m in r.get('cvss_metrics',[]) if isinstance(m,dict))
                if pub and (not g['published'] or pub<g['published']): g['published']=pub
            if src=='CISA – KEV' and len(ids)==1:
                g['kev']=True; g['kev_date']=date
        if src=='CERT-FR' and date and cutoff<=date<=now and r.get('kind') in ('Alerte CERT-FR','Avis CERT-FR'):
            bulletins.append(r)
        # Explicit heuristic, not evidence of exploitation or a zero-day.
        text=str(r.get('title',''))+' '+str(r.get('title_fr',''))
        if not ids and src in good and date and cutoff<=date<=now and re.search(r'urgent|urgence|out.of.band|hors.cycle|emergency|zero.day|jour zéro|exploitation active|actively exploited',text,re.I):
            signals.append({'label':'Publication au vocabulaire urgent, sans CVE extraite','title':r.get('title_fr') or r.get('title'),'url':r.get('url'),'evidence':src})
    prev=old.get('cves',{}); baseline=bool(old.get('last_run'))
    prev_run=stamp(old.get('last_run'))
    comparable=baseline and prev_run is not None and dt.timedelta(0)<=now-prev_run<=dt.timedelta(hours=6)
    prev_good=set(old.get('good',[]))
    eps_values=epss.get('values',{}) if epss.get('ok') else {}
    state={}; radar=collections.defaultdict(lambda:[0,0,0,0]); recent=[]
    for c,g in groups.items():
        s=max(g['scores'],default=None); k=g['kev']; e=number(eps_values.get(c),1)
        latest=g['latest']; pub=g['published']; kd=g['kev_date']; o=prev.get(c,{})
        representative=next((r for r in g['rows'] if r.get('source')=='NIST – NVD'),g['rows'][0]); kr=next((r for r in g['rows'] if r.get('source')=='CISA – KEV'),None)
        translated=representative.get('title_fr') or representative.get('title') or c
        action=(kr or representative).get('action_fr') or (kr or representative).get('action') or ''
        state[c]={'score':s,'kev':k,'epss':e,'epss_date':epss.get('date') if e is not None else None,'last_seen':now.isoformat()}
        changes=[]
        if comparable and o and stamp(o.get('last_seen')) and abs((prev_run-stamp(o['last_seen'])).total_seconds())<60:
            if k and not o.get('kev') and 'CISA – KEV' in good and 'CISA – KEV' in prev_good: changes.append('Exploitation confirmée par ajout KEV observé')
            oldscore=number(o.get('score'))
            if s is not None and oldscore is not None and s>oldscore and 'NIST – NVD' in good and 'NIST – NVD' in prev_good: changes.append(f'CVSS NVD : {score(oldscore)} → {score(s)}')
            oe=number(o.get('epss'),1)
            if e is not None and oe is not None and epss.get('date') and o.get('epss_date')!=epss.get('date') and e-oe>=.10: changes.append(f'EPSS : {pct(oe)} → {pct(e)}')
        versions=collections.defaultdict(dict)
        for m in g['metrics']:
            v=number(m.get('score')); ver=m.get('version'); src=m.get('source')
            if v is not None and ver and src: versions[ver].setdefault(src,set()).add(v)
        for ver, by_source in versions.items():
            if len(by_source)>1 and len(set().union(*by_source.values()))>1:
                divergences.append({'cve':c,'text':'CVSS '+ver+' : '+ ' ; '.join(f'{src} = '+', '.join(map(score,sorted(vals))) for src,vals in sorted(by_source.items()))+' (scores différents, contexte à vérifier).','url':'https://nvd.nist.gov/vuln/detail/'+c})
        if len(set(g['scores']))>1:
            divergences.append({'cve':c,'text':'Scores NVD multiples dans les données : '+', '.join(map(score,sorted(set(g['scores'])))),'url':'https://nvd.nist.gov/vuln/detail/'+c})
        # Same CVE across sources is convergence, not independent confirmation.
        if latest and cutoff<=latest<=now and len(g['sources'] & good)>=2 and (k or (s is not None and s>=7) or (e is not None and e>=.10)):
            signals.append({'label':'Convergence de publications (sources possiblement dépendantes)','title':c+' · '+translated,'url':representative.get('url'),'evidence':', '.join(sorted(g['sources'] & good))})
        if e is not None and e>=.10 and not k and latest and week<=latest<=now:
            signals.append({'label':'EPSS ≥ 10 %, seuil expérimental','title':c+' · '+translated,'url':representative.get('url'),'evidence':f'EPSS {pct(e)} · {epss.get("date")} · exploitation non confirmée par KEV'})
        if changes:
            events.append({'cve':c,'title':translated,'changes':changes,'url':representative.get('url'),'time':now.isoformat()})
        # Pressure measures publication activity only; age of KEV added and NVD publication
        # differ from last-modified. Use one latest observed event per CVE per run.
        activity=max((x for x in (pub,kd,latest) if x),default=None)
        if activity and before<=activity<=now:
            points=5 if k and kd and kd>=before else 3 if s is not None and s>=9 else 2 if s is not None and s>=7 else 1
            for tech in g['tech'] or {'Non classée'}:
                a=radar[tech]; idx=0 if activity>=week else 1; a[idx]+=points; a[2+idx]+=1
        kinds=[]
        if pub and cutoff<=pub<=now: kinds.append('Publication initiale NVD')
        if kd and cutoff<=kd<=now: kinds.append('Ajout KEV')
        if latest and cutoff<=latest<=now and not kinds: kinds.append('Mise à jour observée (NVD)' if pub and pub<cutoff and representative.get('source')=='NIST – NVD' else 'Publication / mise à jour observée')
        if changes: kinds.append('Aggravation observée')
        if kinds:
            priority=0 if k else 1 if s is not None and s>=9 else 2 if s is not None and s>=7 else 3
            recent.append({'cve':c,'title':translated,'title_original':representative.get('title'),'fr':bool(representative.get('title_fr')) or representative.get('source')=='CERT-FR','description':representative.get('description_fr') or representative.get('description') or '', 'action':action,'score':s,'kev':k,'epss':e,'kind':' · '.join(kinds),'priority':priority,'url':representative.get('url'),'kev_url':kr.get('url') if kr else None,'sources':sorted(g['sources']),'tech':sorted(g['tech']),'date':latest.isoformat() if latest else '', 'changes':changes})
    recent.sort(key=lambda r:r['date'],reverse=True); recent.sort(key=lambda r:r['priority'])
    # Retain history of observed changes, never fabricate previous snapshots.
    history=[x for x in old.get('history',[]) if stamp(x.get('time')) and stamp(x['time'])>=now-dt.timedelta(days=30)]
    history=(history+events)[-5000:]
    for c,v in prev.items():
        if c not in state and stamp(v.get('last_seen')) and stamp(v['last_seen'])>=now-dt.timedelta(days=35): state[c]=v
    valid=sum(bool(r.get('title')) and bool(stamp(r.get('date'))) and bool(r.get('url')) for r in rows)
    availability=len(good)/len(h) if h else 0; format_ratio=valid/len(rows) if rows else 0
    confidence=round(60*availability+25*format_ratio+15*bool(tests_ok))
    if not set(CORE).issubset(good): confidence=min(confidence,69)
    if not rows: confidence=min(confidence,25)
    if not tests_ok: confidence=min(confidence,49)
    volumes={k:list(v)[-24:] for k,v in old.get('volumes',{}).items()}
    for r in h:
        if r['status']=='Collecte déclarée OK': volumes[r['name']]=(volumes.get(r['name'],[])+[r['count']])[-24:]
    stats={'metrics_covered':sum(bool(g['metrics']) for g in groups.values()),'translation':data.get('translation_fr',{}),'confidence':confidence,'availability':availability,'format_ratio':format_ratio,'good':len(good),'total':len(h),'tests_ok':tests_ok,'rows':len(rows),'cves':len(groups),'epss':epss,'epss_covered':sum(c in eps_values for c in groups),'comparable':comparable,'baseline':baseline,'recent':recent,'bulletins':bulletins,'signals':signals,'divergences':divergences,'events':events,'history':history,'radar':dict(radar),'health':h,'now':now.isoformat(),'last_run':data.get('last_run')}
    return stats,{'last_run':now.isoformat(),'good':sorted(good),'cves':state,'epss':epss,'history':history,'volumes':volumes}

CSS='''*{box-sizing:border-box}html{scroll-behavior:smooth}body{margin:0;background:#0b1220;color:#e9f0fa;font:16px/1.5 system-ui,sans-serif}main{max-width:1180px;margin:auto;padding:20px}header{padding:18px 0 8px}h1{font-size:clamp(26px,5vw,43px);line-height:1.15;margin:8px 0}h2{font-size:22px;margin:0 0 12px}h3{font-size:17px;margin:0 0 7px}p{margin:8px 0}.eyebrow{font-size:12px;letter-spacing:2px;color:#67e8d5;font-weight:800}.muted,small{color:#a7b8cc}.nav{display:flex;flex-wrap:wrap;gap:8px;margin:18px 0}.nav a,.back{display:inline-block;padding:11px 14px;background:#1a293d;border:1px solid #35465e;border-radius:10px;text-decoration:none;color:#e9f0fa}a{color:#75e3dd;overflow-wrap:anywhere}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(145px,1fr));gap:10px}.kpi,.panel,.item{background:#142135;border:1px solid #293b53;border-radius:15px;padding:15px;min-width:0}.panel{margin:16px 0;scroll-margin-top:12px}.num{font-size:32px;font-weight:800;display:block;line-height:1.2}.ok{color:#76e2c7}.warn{color:#ffcb82}.bad{color:#ff9292}.tag{display:inline-block;font-size:12px;padding:4px 8px;border:1px solid #42536a;border-radius:6px;margin:3px 4px 3px 0}.item{margin:8px 0;background:#101b2c;overflow-wrap:anywhere}summary{cursor:pointer;min-height:44px;padding:7px 0;font-weight:650}summary::marker{color:#75e3dd}.bar{height:9px;background:#293b53;border-radius:8px;overflow:hidden;margin:5px 0}.bar span{display:block;height:100%;background:#61d7ce}.old span{background:#899bb2}.row{display:flex;justify-content:space-between;gap:8px;flex-wrap:wrap}.notice{border-left:4px solid #ffcb82;padding:10px 12px;background:#302a23;border-radius:7px}.tablewrap{overflow-x:auto}table{width:100%;border-collapse:collapse;font-size:14px}td,th{text-align:left;padding:9px;border-bottom:1px solid #293b53;vertical-align:top}th{color:#a7b8cc}footer{margin:22px 0;color:#a7b8cc;font-size:13px}@media(max-width:500px){main{padding:12px}.panel{padding:12px}.grid{grid-template-columns:repeat(2,minmax(0,1fr))}.num{font-size:26px}}@media print{body{background:white;color:black}main{max-width:none}.panel,.item,.kpi{background:white;border:1px solid #aaa;color:black;break-inside:avoid}.muted,small,a,.ok,.warn,.bad{color:#222}.nav,.back{display:none}}'''

def render(s):
    recent=s['recent']; health=s['health']; radar=s['radar']; eps=s['epss']; confidence=s['confidence']; levels=[sum(r['priority']==i for r in recent) for i in range(4)]
    out=['<!doctype html><html lang="fr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="theme-color" content="#0b1220"><meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'; base-uri \'none\'; form-action \'none\'"><title>CyberWatch 76 · Anticipation</title><style>'+CSS+'</style></head><body><main><header><a class="back" href="./index.html">← Veille classique</a><p class="eyebrow">CYBERWATCH 76 / V4</p><h1>Anticipation cyber</h1><p class="muted">Veille publique autonome · génération '+esc(local(s['now']))+' (Paris) · collecte '+esc(local(s['last_run']))+'</p></header>']
    out.append('<nav class="nav">'+''.join(f'<a href="#{a}">{b}</a>' for a,b in [('bulletin','Bulletin 24 h'),('coverage','Angles morts'),('radar','Radar'),('signals','Signaux'),('changes','Évolutions'),('contradictions','Divergences')])+'</nav>')
    if s['good']<s['total'] or not eps.get('ok') or not s['comparable']:
        out.append('<p class="notice">'+('Couverture dégradée : au moins une source de collecte nécessite une vérification. ' if s['good']<s['total'] else '')+('EPSS indisponible : aucune estimation récente utilisée. ' if not eps.get('ok') else '')+('Historique comparable absent : les aggravations ne peuvent pas encore être mesurées de manière fiable. ' if not s['comparable'] else '')+'Aucun résultat ne prouve l’absence de menace.</p>')
    out.append('<div class="grid">')
    for n,label,cls in [(f'{confidence}/100','Indice technique de veille','ok' if confidence>=90 else 'warn'),(f'{s["good"]}/{s["total"]}','Sources déclarées OK','ok' if s['good']==s['total'] else 'warn'),(len(recent),'CVE signalées sur 24 h',''),(levels[0],'CVE signalées, présentes dans KEV','bad'),(levels[1],'Autres CVE critiques','bad'),(len(s['events']),'Aggravations observées','warn')]:
        out.append(f'<div class="kpi"><span class="num {cls}">{n}</span><small>{label}</small></div>')
    out.append('</div><section class="panel" id="bulletin"><h2>Bulletin décisionnel · 24 heures glissantes</h2><p class="muted">CVE dédupliquées, avis CERT-FR comptés séparément. NVD peut republier une ancienne CVE ; KEV indique un ajout au catalogue, pas la date initiale d’exploitation ; les dates sans heure sont traitées à minuit UTC, donc les fenêtres horaires sont approximatives pour ces données. Priorités externes, sans inventaire du SI.</p>')
    if not recent: out.append('<p>Aucune CVE récente trouvée dans les données disponibles ; ce résultat dépend de la couverture ci-dessous.</p>')
    for idx,label in enumerate(['P1 · Exploitation confirmée (catalogue KEV)','P1 · Criticité CVSS ≥ 9','P2 · Criticité CVSS 7 à 8,9','P3 · À qualifier / à surveiller']):
        subset=[r for r in recent if r['priority']==idx]
        out.append(f'<details {"open" if idx==0 else ""}><summary>{label} — {len(subset)}</summary>')
        for r in subset:
            out.append('<article class="item"><h3>'+esc(r['cve'])+' · '+esc(r['title'])+'</h3><span class="tag">'+esc(r['kind'])+'</span><span class="tag">CVSS NVD '+score(r['score'])+'</span><span class="tag">EPSS '+pct(r['epss'])+'</span><p class="muted">'+esc(local(r['date']))+' · '+esc(', '.join(r['tech']) or 'Technologie à qualifier')+'</p>')
            if not r['fr']: out.append('<small>Texte source non encore traduit.</small>')
            if r['description']: out.append('<p>'+esc(r['description'][:800])+'</p>')
            if r['action']: out.append('<p><strong>Action publiée :</strong> '+esc(r['action'][:700])+'</p>')
            else: out.append('<p><strong>Action proposée :</strong> vérifier l’applicabilité, les versions et le correctif dans le bulletin éditeur.</p>')
            if r['changes']: out.append('<p class="warn">'+esc(' ; '.join(r['changes']))+'</p>')
            if r['title_original'] and r['title_original']!=r['title']: out.append('<small>Original : '+esc(r['title_original'])+'</small><br>')
            out.append(link(r['url'],'Fiche source')+' · '+link(r['kev_url'],'Catalogue KEV') if r['kev_url'] else link(r['url'],'Fiche source'))
            out.append('</article>')
        out.append('</details>')
    out.append('<details><summary>Alertes et avis CERT-FR datés des dernières 24 h — '+str(len(s['bulletins']))+'</summary>')
    for r in s['bulletins']: out.append('<article class="item">'+link(r.get('url'),r.get('title'))+'<br><small>'+esc(r.get('kind'))+' · '+esc(local(r.get('date')))+'</small></article>')
    out.append('</details></section><section class="panel" id="coverage"><h2>Angles morts & confiance</h2><p>Indice expérimental : 60 % sources fraîches sans erreur ni avertissement, 25 % champs essentiels présents, 15 % tests internes réussis. Plafond 69 si une source essentielle est dégradée. Il ne mesure ni l’exhaustivité ni la protection du SI.</p><p class="muted">Disponibilité déclarée '+pct(s['availability'])+' · champs présents '+pct(s['format_ratio'])+' · tests '+('OK' if s['tests_ok'] else 'échec')+'. Une collecte OK ne garantit pas que le fournisseur a publié toutes les alertes. À partir de cinq collectes valides, une variation de volume au-delà d’un facteur quatre par rapport à la médiane des 24 dernières est signalée ; ce seuil est expérimental.</p><div class="tablewrap"><table><thead><tr><th>Source</th><th>État</th><th>Dernier succès déclaré</th><th>Volume</th></tr></thead><tbody>')
    for r in health: out.append(f'<tr><td>{esc(r["name"])}</td><td class="{"ok" if r["status"]=="Collecte déclarée OK" else "warn"}">{esc(r["status"])}<br><small>{esc(r["warning"])}</small></td><td>{esc(local(r["time"]))}</td><td>{r["count"] if isinstance(r["count"],int) else "N/D"}</td></tr>')
    tr=s['translation']; out.append('</tbody></table></div>')
    if isinstance(tr,dict) and isinstance(tr.get('total'),int):
        out.append('<p>Traduction intégrale des publications hors CERT-FR : '+esc(tr.get('complete',0))+'/'+esc(tr['total'])+(' · incident de traduction signalé' if tr.get('error') else '')+'. Les textes originaux restent disponibles.</p>')
    else: out.append('<p>État du moteur de traduction non remonté par cette collecte.</p>')
    out.append('<p>EPSS : '+('disponible' if eps.get('ok') else 'indisponible')+' · date '+esc(eps.get('date') or 'N/D')+' · '+str(s['epss_covered'])+'/'+str(s['cves'])+' CVE avec score utilisable. '+link('https://www.first.org/epss/','Méthode FIRST')+'.</p><p>Sources éditeurs non raccordées directement : leur couverture dépend des agrégateurs. Aucun contrôle indépendant de l’exhaustivité des flux.</p></section>')
    out.append('<section class="panel" id="radar"><h2>Radar de pression par technologie</h2><p class="muted">Points bruts sur 7 jours vs les 7 jours précédents, 5 pour un ajout KEV récent, 3 pour CVSS ≥ 9, 2 pour CVSS ≥ 7, 1 sinon. Une CVE par domaine ; une CVE peut relever de plusieurs domaines. Dernière activité connue uniquement : les mises à jour peuvent déplacer des CVE entre périodes. Comparaison non exhaustive, biaisée par la couverture et l’historique disponible. Ce n’est pas une probabilité d’attaque.</p>')
    maxv=max((max(a[:2]) for a in radar.values()),default=1) or 1
    for tech,a in sorted(radar.items(),key=lambda x:-x[1][0]):
        out.append(f'<div class="item"><div class="row"><strong>{esc(tech)}</strong><small>{a[2]} CVE / {a[3]} auparavant</small></div><div class="row"><small>7 jours</small><strong>{a[0]} pts</strong></div><div class="bar"><span style="width:{100*a[0]/maxv:.2f}%"></span></div><div class="row"><small>7 jours précédents</small><strong>{a[1]} pts</strong></div><div class="bar old"><span style="width:{100*a[1]/maxv:.2f}%"></span></div></div>')
    if not radar: out.append('<p>Pas assez de données datées.</p>')
    out.append('</section><section class="panel" id="signals"><h2>Signaux à examiner</h2><p class="muted">Heuristiques, pas des prédictions de zero-day. EPSS estime l’exploitation dans les 30 jours à l’échelle de la population, pas le risque propre à une organisation. Seuil de 10 % choisi pour ce prototype. Affichage limité à 100 signaux.</p>')
    for x in s['signals'][:100]: out.append('<article class="item"><span class="tag warn">'+esc(x['label'])+'</span><p>'+link(x['url'],x['title'])+'</p><small>'+esc(x['evidence'])+'</small></article>')
    if not s['signals']: out.append('<p>Aucun signal détecté selon ces règles.</p>')
    out.append(f'<p class="muted">{len(s["signals"])} signaux au total (plusieurs signaux peuvent concerner une CVE).</p></section><section class="panel" id="changes"><h2>Aggravations & historique observé</h2><p class="muted">Comparaison entre collectes rapprochées : ajout KEV, augmentation CVSS NVD, hausse EPSS ≥ 10 points. Aucune aggravation inférée lors d’une initialisation ou si une source requise est dégradée. Historique 30 jours, dépendant du cache GitHub.</p>')
    if not s['history']: out.append('<p>Pas encore d’aggravation historisée. Une absence de données antérieures n’équivaut pas à une absence de changement.</p>')
    for x in reversed(s['history'][-150:]): out.append('<article class="item">'+link(x['url'],x['cve']+' · '+x['title'])+'<p class="warn">'+esc(' ; '.join(x['changes']))+'</p><small>Observé le '+esc(local(x['time']))+'</small></article>')
    out.append('</section><section class="panel" id="contradictions"><h2>Divergences & limites de preuve</h2><p>Le module compare les scores CVSS de même version provenant d’émetteurs distincts tels que référencés par NVD. Une différence peut refléter un contexte ou un vecteur différent, pas nécessairement une erreur. Les plages de versions et les affirmations d’exploitation par éditeur ne sont pas structurées : leur comparaison automatique reste à développer. CVE disposant de métriques détaillées : '+str(s['metrics_covered'])+'/'+str(s['cves'])+'. L’absence de signal ne signifie pas accord des sources.</p>')
    for x in s['divergences']: out.append('<article class="item">'+link(x['url'],x['cve'])+'<p>'+esc(x['text'])+'</p></article>')
    if not s['divergences']: out.append('<p>Aucune divergence de ce type observée dans le jeu de données.</p>')
    out.append('</section><footer>CyberWatch 76 V4 · Informations publiques uniquement. Traductions automatiques à vérifier auprès des sources. Ne pas utiliser pour conclure à l’exposition réelle d’un SI. Les décisions et corrections nécessitent une validation technique. Le présent rapport est régénéré lors des collectes ; vérifiez son horodatage.</footer></main></body></html>')
    return ''.join(out)

def selftest():
    now=dt.datetime(2026,1,2,12,tzinfo=UTC); t=now.isoformat(); c='CVE-2026-1234'
    src={n:{'ok':True,'time':t,'count':2} for n in CORE}
    def row(source,**kw): return dict({'source':source,'title':'<script>test</script>','url':'https://example.org','date':t,'cves':[c],'tech':['Réseau'],'score':9.8,'exploited':True},**kw)
    data={'sources':src,'configured':list(CORE),'items':[row('NIST – NVD',published=t),row('CERT-FR',cves=[c,'CVE-2026-5678'])],'last_run':t}
    a,b=build(data,{},now,{'ok':False}); assert a['confidence']==100 and len(a['recent'])==2 and not a['events']; assert sum(r['kev'] for r in a['recent'])==0; assert next(r for r in a['recent'] if r['cve'].endswith('5678'))['score'] is None
    assert '<script>test</script>' not in render(a)
    data['items'].append(row('CISA – KEV')); a,b2=build(data,b,now+dt.timedelta(minutes=1),{'ok':False}); assert len(a['events'])==1 and a['events'][0]['cve']==c
    data['sources']['CISA – KEV']['ok']=False; a,_=build(data,b,now+dt.timedelta(minutes=2),{'ok':False}); assert a['confidence']<=69 and not a['events']
    assert link('javascript:alert(1)','x')=='x'
    data['items'][0]['cvss_metrics']=[{'source':'nvd@nist.gov','version':'3.1','score':9.8},{'source':'cna@example.org','version':'3.1','score':7.5},{'source':'cna@example.org','version':'4.0','score':8.0}]
    a,_=build(data,{},now,{'ok':False}); assert len(a['divergences'])==1 and '3.1' in a['divergences'][0]['text']
    a,_=build(data,{'volumes':{'CERT-FR':[100]*5}},now,{'ok':False}); assert any(x['status'].startswith('Volume atypique') for x in a['health'])
    print('Autotests : OK')

def main():
    selftest()
    if '--self-test' in sys.argv: return
    data=load(SITE/'data.json',{}); assert isinstance(data.get('items'),list) and 'sources' in data, 'data.json incompatible'
    now=dt.datetime.now(UTC); old=load(CACHE,{})
    ids={str(c).upper() for r in data['items'] if isinstance(r,dict) for c in r.get('cves',[]) if CVE.fullmatch(str(c))}
    eps=fetch_epss(ids,old,now); stats,state=build(data,old,now,eps)
    target=SITE/'anticipation.html'; temp=target.with_suffix('.tmp'); temp.write_text(render(stats),encoding='utf-8'); os.replace(temp,target)
    # Inject a link only in the published copy. The original interface remains intact.
    index=SITE/'index.html'; text=index.read_text(encoding='utf-8'); marker='id="cw-anticipation"'
    if marker not in text:
        nav='<div id="cw-anticipation" style="padding:12px;margin:12px auto;max-width:1100px"><a href="./anticipation.html" style="display:block;padding:14px;border:1px solid #5eead4;border-radius:12px;color:#5eead4;text-decoration:none;font-weight:bold">✦ CyberWatch V4 · Radar, bulletin et anticipation →</a></div>'
        text,n=re.subn(r'(<main\b[^>]*>)',lambda m:m.group(0)+nav,text,count=1,flags=re.I)
        if not n: text,n=re.subn(r'(<body\b[^>]*>)',lambda m:m.group(0)+nav,text,count=1,flags=re.I)
        if not n: raise ValueError('Point insertion index non trouvé')
        index.write_text(text,encoding='utf-8')
    save(CACHE,state)
    print(f'V4 : {len(stats["recent"])} CVE récentes, {len(stats["events"])} aggravations, {stats["good"]}/{stats["total"]} sources déclarées OK')
if __name__=='__main__': main()
