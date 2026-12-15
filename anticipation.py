#!/usr/bin/env python3
"""VIGIROK V5.0 — mesures distinctes de fiabilité, couverture et pression publiques."""
import collections, csv, datetime as dt, gzip, html, io, json, math, os, re, statistics, sys, urllib.request
from pathlib import Path
from urllib.parse import urlparse
from zoneinfo import ZoneInfo
from priority_rules import ORDER, classify
ROOT=Path(__file__).resolve().parent
CACHE=ROOT/'.cache'/'anticipation-v1.json'
SITE=ROOT/'site'
UTC=dt.timezone.utc
PARIS=ZoneInfo('Europe/Paris')
CVE=re.compile(r'CVE-\d{4}-\d{4,}',re.I)
EPSS_URL='https://epss.empiricalsecurity.com/epss_scores-current.csv.gz'
CORE=('CERT-FR','CISA – KEV','NIST – NVD','Microsoft – MSRC','CERT-EU')
# Public reference plan, not an inventory, not a census of worldwide sources.
PLAN=CORE+('Apple Security','Android Security','Cisco PSIRT','Fortinet PSIRT',
           'Broadcom Security','Citrix Security','WordPress Security','Apache HTTP Server',
           'Debian Security','Ubuntu Security','PHP Security','Red Hat Security','Gentoo Security')
HOURS=336
MIN_WEEK=152 # ceil(90% of 168 hours)


def history_maturity(old,now,healthy):
    slot=int(now.timestamp()//3600)
    observed={int(k):v is True for k,v in old.get('observed_hours',{}).items()
              if str(k).isdigit() and slot-HOURS+1<=int(k)<=slot}
    # Count actual runs, not dates advertised by feeds. Several runs in one hour count once.
    observed[slot]=bool(healthy)
    first=old.get('first_observed_hour')
    if not isinstance(first,int) or first>slot: first=slot
    good={k for k,v in observed.items() if v}
    recent=sum(k>=slot-167 for k in good)
    previous=len(good)-recent
    boundaries=[slot-336,*sorted(good),slot+1]
    gap=max(b-a-1 for a,b in zip(boundaries,boundaries[1:]))
    ready=(healthy and slot-first>=HOURS-1 and recent>=MIN_WEEK and previous>=MIN_WEEK and gap<=6)
    return {'good':len(good),'recent':recent,'previous':previous,'gap':gap,
            'ready':ready,'observed':len(observed),'first':first,'slot':slot}, {str(k):v for k,v in observed.items()}


def eps_fresh(eps,now):
    try:
        age=(now.date()-dt.date.fromisoformat(eps.get('date',''))).days
        return eps.get('ok') is True and 0<=age<=3
    except (ValueError,TypeError): return False


def quality_metrics(recent):
    # Only fields actually obtained from upstream; text mentioning a version is not a structured range.
    n=len(recent)
    def source_ok(r):
        try: return urlparse(str(r.get('url',''))).scheme=='https' and bool(urlparse(str(r.get('url',''))).hostname)
        except ValueError: return False
    flags=[]
    for r in recent:
        record=r.get('record') or {}
        flags.append((bool(r.get('title_original')) and bool(stamp(r.get('date'))) and bool(r.get('description')) and source_ok(r),
                      number(r.get('score')) is not None,
                      any(x.get('versions') for x in record.get('affected',[])),
                      bool(r.get('action') or record.get('solutions') or record.get('workarounds'))))
    names=('Fiche source, date et description','Score CVSS NVD disponible','Versions structurées déclarées','Mesure publiée renseignée')
    checks=[(name,sum(row[i] for row in flags)) for i,name in enumerate(names)]
    complete=sum(all(row) for row in flags)
    return {'n':n,'fields':checks,'complete':complete,'score':round(100*complete/n) if n else None}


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
        req=urllib.request.Request(EPSS_URL,headers={'User-Agent':'VIGIROK/4 public EPSS reader'})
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
    from history_rules import SCHEMA, comparable as can_compare, kev_additions, retained_events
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
    comparable=can_compare(old,now)
    catalog={c:g['kev_date'].isoformat() if g['kev_date'] else None for c,g in groups.items() if g['kev']}
    additions=kev_additions(catalog,old,good,now)
    prev_good=set(old.get('good',[]))
    epss={**epss,'ok':eps_fresh(epss,now)}
    eps_values=epss.get('values',{}) if epss.get('ok') else {}
    state={}; radar=collections.defaultdict(lambda:[0,0,0,0]); recent=[]
    for c,g in groups.items():
        s=max(g['scores'],default=None); k=g['kev']; e=number(eps_values.get(c),1)
        latest=g['latest']; pub=g['published']; kd=g['kev_date']; o=prev.get(c,{})
        representative=next((r for r in g['rows'] if r.get('source')=='NIST – NVD'),g['rows'][0]); kr=next((r for r in g['rows'] if r.get('source')=='CISA – KEV'),None)
        translated=representative.get('title_fr') or representative.get('title') or c
        action=next((r.get('action_fr') or r.get('action') for r in [kr,representative] if r and (r.get('action_fr') or r.get('action'))), '')
        direct_metrics={}
        for m in g['metrics']:
            v=number(m.get('score')); ver=m.get('version'); issuer=m.get('source')
            if v is not None and ver and issuer:
                key=str(ver)+'|'+str(issuer)
                direct_metrics[key]=max(v,direct_metrics.get(key,0))
        state[c]={'score':s,'kev':k,'epss':e,'epss_date':epss.get('date') if e is not None else None,'last_seen':now.isoformat(),'direct_metrics':direct_metrics}
        changes=[]
        if c in additions: changes.append('Nouvelle inscription au catalogue KEV observée (date CISA, précision au jour)')
        if comparable and o and stamp(o.get('last_seen')) and abs((prev_run-stamp(o['last_seen'])).total_seconds())<60:
            if 'NIST – NVD' in good and 'NIST – NVD' in prev_good:
                for key,v in sorted(direct_metrics.items()):
                    oldscore=number(o.get('direct_metrics',{}).get(key))
                    if oldscore is not None and v>oldscore:
                        changes.append(f'CVSS {key} : {score(oldscore)} → {score(v)}')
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
            p,_=classify(k,s,e)
            for tech in g['tech'] or {'Non classée'}:
                a=radar[tech]; idx=0 if activity>=week else 1; a[idx]+=1; a[2+idx]+=int(p in ('P1','P2'))
        kinds=[]
        if pub and cutoff<=pub<=now: kinds.append('Publication initiale NVD')
        if kd and cutoff<=kd<=now: kinds.append('Ajout KEV')
        if latest and cutoff<=latest<=now and not kinds: kinds.append('Mise à jour observée (NVD)' if pub and pub<cutoff and representative.get('source')=='NIST – NVD' else 'Publication / mise à jour observée')
        if changes: kinds.append('Aggravation observée')
        if latest and cutoff<=latest<=now:
            priority=ORDER.index(classify(k,s,e)[0])
            recent.append({'cve':c,'title':translated,'title_original':representative.get('title'),'fr':bool(representative.get('title_fr')) or representative.get('source')=='CERT-FR','description':representative.get('description_fr') or representative.get('description') or '', 'action':action,'score':s,'kev':k,'epss':e,'kind':' · '.join(kinds),'priority':priority,'url':representative.get('url'),'kev_url':kr.get('url') if kr else None,'sources':sorted(g['sources']),'tech':sorted(g['tech']),'date':latest.isoformat() if latest else '', 'changes':changes})
    recent.sort(key=lambda r:r['date'],reverse=True); recent.sort(key=lambda r:r['priority'])
    # Retain history of observed changes, never fabricate previous snapshots.
    history=[x for x in retained_events(old,'history') if stamp(x.get('time')) and stamp(x['time'])>=now-dt.timedelta(days=30)]
    history=(history+events)[-5000:]
    for c,v in prev.items():
        if c not in state and stamp(v.get('last_seen')) and stamp(v['last_seen'])>=now-dt.timedelta(days=35): state[c]=v
    valid=sum(bool(r.get('title')) and bool(stamp(r.get('date'))) and bool(r.get('url')) for r in rows)
    availability=len(good)/len(h) if h else 0; format_ratio=valid/len(rows) if rows else 0
    # Health is about the active collector only; EPSS is a distinct enrichment channel.
    collection_health=round(100*availability)
    if not rows: collection_health=0
    # Tests are displayed separately; never change a measured percentage by an arbitrary cap.
    configured=set(data.get('configured',[]))
    connected=[x for x in PLAN if x in configured]
    coverage={'connected':connected,'missing':[x for x in PLAN if x not in configured],'total':len(PLAN),
              'score':round(100*len(connected)/len(PLAN))}
    # Start a comparable time series when the source perimeter changes; retain CVE history and volumes.
    perimeter=sorted(configured | set(CORE))
    previous_perimeter=old.get('pressure_perimeter',sorted(CORE))
    perimeter_changed=previous_perimeter!=perimeter
    maturity_input=old if not perimeter_changed else {k:v for k,v in old.items() if k not in ('observed_hours','first_observed_hour')}
    maturity,observed_hours=history_maturity(maturity_input,now,bool(rows) and set(perimeter).issubset(good) and tests_ok)
    editor_names={'Cisco PSIRT','Fortinet PSIRT','Debian Security','Ubuntu Security','Red Hat Security','Gentoo Security'}
    editor_recent=sorted([r for r in rows if r.get('source') in editor_names and stamp(r.get('date')) and cutoff<=stamp(r['date'])<=now],key=lambda r:r['date'],reverse=True)
    quality=quality_metrics(recent)
    # A direct count of distinct CVEs, deduplicated across technologies.
    # Per-domain radar can count a CVE in more than one technology; do not sum it globally.
    pressure=[0,0]
    for g in groups.values():
        activity=max((x for x in (g['published'],g['kev_date'],g['latest']) if x),default=None)
        if activity and before<=activity<=now:
            pressure[0 if activity>=week else 1]+=1
    confidence=collection_health
    volumes={k:list(v)[-24:] for k,v in old.get('volumes',{}).items()}
    for r in h:
        if r['status']=='Collecte déclarée OK': volumes[r['name']]=(volumes.get(r['name'],[])+[r['count']])[-24:]
    stats={'editor_recent':editor_recent,'perimeter_changed':perimeter_changed,'metrics_covered':sum(bool(g['metrics']) for g in groups.values()),'translation':data.get('translation_fr',{}),'confidence':confidence,'availability':availability,'format_ratio':format_ratio,'good':len(good),'total':len(h),'tests_ok':tests_ok,'rows':len(rows),'cves':len(groups),'epss':epss,'epss_covered':sum(number(eps_values.get(c),1) is not None for c in groups),'coverage_plan':coverage,'maturity':maturity,'quality':quality,'pressure':pressure,'comparable':comparable,'baseline':baseline,'recent':recent,'bulletins':bulletins,'signals':signals,'divergences':divergences,'events':events,'history':history,'radar':dict(radar),'health':h,'now':now.isoformat(),'last_run':data.get('last_run')}
    return stats,{'history_schema':SCHEMA,'kev_catalog':catalog if 'CISA – KEV' in good else None,'last_run':now.isoformat(),'good':sorted(good),'cves':state,'epss':epss,'history':history,'volumes':volumes,'observed_hours':observed_hours,'first_observed_hour':maturity['first'],'pressure_perimeter':perimeter}

CSS=''' .decision{display:flex;flex-direction:column}.decision h3{min-height:2.5em}.decision .advice{margin-top:auto}.advice{border-left:3px solid #61d7ce;padding:8px 10px;background:#101b2c;border-radius:4px}.expert{margin:12px 0;border:1px solid #35465e;border-radius:9px;padding:4px 12px;color:#a7b8cc}.expert>div{padding-bottom:10px}.decision-grid{grid-template-columns:repeat(auto-fit,minmax(min(100%,190px),1fr))!important}@media(max-width:1050px){.decision-grid{grid-template-columns:repeat(2,minmax(0,1fr))!important}.decision-grid>.decision:last-child{grid-column:1/-1}}@media(max-width:500px){.decision-grid{grid-template-columns:1fr!important}} *{box-sizing:border-box}html{scroll-behavior:smooth}body{margin:0;background:#0b1220;color:#e9f0fa;font:16px/1.5 system-ui,sans-serif}main{max-width:1180px;margin:auto;padding:20px}header{padding:18px 0 8px}h1{font-size:clamp(26px,5vw,43px);line-height:1.15;margin:8px 0}h2{font-size:22px;margin:0 0 12px}h3{font-size:17px;margin:0 0 7px}p{margin:8px 0}.eyebrow{font-size:12px;letter-spacing:2px;color:#67e8d5;font-weight:800}.muted,small{color:#a7b8cc}.nav{display:flex;flex-wrap:wrap;gap:8px;margin:18px 0}.nav a,.back{display:inline-block;padding:11px 14px;background:#1a293d;border:1px solid #35465e;border-radius:10px;text-decoration:none;color:#e9f0fa}a{color:#75e3dd;overflow-wrap:anywhere}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(145px,1fr));gap:10px}.kpi,.panel,.item{background:#142135;border:1px solid #293b53;border-radius:15px;padding:15px;min-width:0}.panel{margin:16px 0;scroll-margin-top:12px}.num{font-size:32px;font-weight:800;display:block;line-height:1.2}.ok{color:#76e2c7}.warn{color:#ffcb82}.bad{color:#ff9292}.tag{display:inline-block;font-size:12px;padding:4px 8px;border:1px solid #42536a;border-radius:6px;margin:3px 4px 3px 0}.item{margin:8px 0;background:#101b2c;overflow-wrap:anywhere}summary{cursor:pointer;min-height:44px;padding:7px 0;font-weight:650}summary::marker{color:#75e3dd}.bar{height:9px;background:#293b53;border-radius:8px;overflow:hidden;margin:5px 0}.bar span{display:block;height:100%;background:#61d7ce}.old span{background:#899bb2}.row{display:flex;justify-content:space-between;gap:8px;flex-wrap:wrap}.notice{border-left:4px solid #ffcb82;padding:10px 12px;background:#302a23;border-radius:7px}.tablewrap{overflow-x:auto}table{width:100%;border-collapse:collapse;font-size:14px}td,th{text-align:left;padding:9px;border-bottom:1px solid #293b53;vertical-align:top}th{color:#a7b8cc}footer{margin:22px 0;color:#a7b8cc;font-size:13px}@media(max-width:500px){main{padding:12px}.panel{padding:12px}.grid{grid-template-columns:repeat(2,minmax(0,1fr))}.num{font-size:26px}}@media print{body{background:white;color:black}main{max-width:none}.panel,.item,.kpi{background:white;border:1px solid #aaa;color:black;break-inside:avoid}.muted,small,a,.ok,.warn,.bad{color:#222}.nav,.back{display:none}}'''

def expert(text,label="Détails techniques et méthode de calcul"):
    return '<details class="expert"><summary>'+esc(label)+'</summary><div>'+text+'</div></details>'


def advice(text):
    return '<p class="advice"><strong>Action recommandée :</strong> '+esc(text)+'</p>'


def decision_cards(s):
    m=s['maturity']; p=s['coverage_plan']; q=s['quality']; pressure=s['pressure']; c=s['confidence']
    if c==100:
        f=('Collecte opérationnelle', f"Les {s['total']} sources configurées ont fourni des données récentes, sans anomalie signalée.", 'Aucune anomalie de collecte à traiter selon les contrôles actuels.','ok')
    elif not s['rows'] or not s['good']:
        f=('Collecte non fiable', 'Aucune publication disponible ou aucune source ne passe les contrôles.', 'Vérifier les sources et relancer la collecte si nécessaire.','bad')
    else:
        f=('Collecte à vérifier', f"{s['good']} sources sur {s['total']} passent les contrôles. Certaines informations peuvent manquer.", 'Consulter les angles morts et contrôler les sources concernées.','warn')
    if not s['tests_ok']: f=('Contrôles en échec','Les tests du moteur ont signalé un problème.','Vérifier les journaux avant de se fier au bulletin.','bad')
    coverage=('Couverture partielle' if p['missing'] else 'Plan raccordé',f"{len(p['connected'])} sources sur {p['total']} prévues sont raccordées directement. Cela ne mesure pas toutes les menaces mondiales.", 'Consulter directement les sources manquantes si nécessaire.' if p['missing'] else 'Réexaminer périodiquement le plan de veille.', 'warn' if p['missing'] else 'ok')
    history=('Recul suffisant' if m['ready'] else 'Historique en construction',f"{m['good']} heures avec une collecte valide sur les 336 heures attendues en 14 jours, pour les sources actuellement configurées.", 'Comparer les tendances avec prudence.' if m['ready'] else 'Laisser les collectes se poursuivre ; ne pas conclure à une tendance.', 'ok' if m['ready'] else 'warn')
    if q['score'] is None: quality=('Non mesurable','Aucune CVE récente à évaluer.','Contrôler la collecte et la période.','warn')
    else: quality=('Informations complètes' if q['score']==100 else 'Informations à compléter',f"Sur {q['n']} CVE du bulletin, {q['complete']} réunissent les quatre champs documentaires mesurés. Leur présence ne garantit pas leur exactitude.", 'Vérifier les versions touchées et les correctifs auprès des éditeurs avant toute intervention.','warn' if q['score']<100 else 'ok')
    if not s['rows']: trend=('Non mesurable','Aucune donnée disponible.','Vérifier la collecte.','warn')
    elif not m['ready']: trend=('Tendance non déterminée','Pas encore assez de collectes comparables pour savoir si les publications augmentent ou diminuent. Les volumes mesurés restent accessibles plus bas.','Examiner les technologies les plus signalées, sans conclure à une hausse du risque.','warn')
    else:
        delta=pressure[0]-pressure[1]; label='Activité en hausse' if delta>0 else 'Activité en baisse' if delta<0 else 'Activité stable'
        trend=(label,f"{pressure[0]} CVE distinctes cette semaine, contre {pressure[1]} la précédente. Ce n’est pas une probabilité d’attaque.",'Examiner les domaines en hausse et confirmer les alertes auprès des sources.','warn' if delta>0 else '')
    cards=[('Sources opérationnelles',f'{s["good"]}/{s["total"]}',f),('Couverture du plan public',f'{p["score"]} %',coverage),('Maturité historique',f'{m["good"]}/{HOURS} h',history),('Complétude documentaire',f'{q["complete"]}/{q["n"]}' if q['n'] else 'N/D',quality),('Activité cyber observée',('En hausse' if pressure[0]>pressure[1] else 'En baisse' if pressure[0]<pressure[1] else 'Stable') if m['ready'] else 'Non établie',trend)]
    return ''.join(f'<div class="kpi decision"><h3>{esc(label)}</h3><span class="num {status[3]}">{esc(value)}</span><p class="{status[3]}"><strong>{esc(status[0])}</strong></p><details class="indicator-details"><summary>Comprendre cet indicateur</summary><p>{esc(status[1])}</p>{advice(status[2])}</details></div>' for label,value,status in cards)


def priority_reason(r):
    return classify(r['kev'],r['score'],r.get('epss'))[1]


def synthesis(s,levels):
    if not s['rows']:
        return '<section class="panel"><h2>Synthèse décisionnelle · 24 h</h2><p>Aucune donnée disponible pour évaluer la situation.</p>'+advice('Contrôler la collecte avant toute conclusion.')+'</section>'
    critical=sum(not r['kev'] and r['score'] is not None and r['score']>=9 for r in s['recent'])
    text=f"{levels[0]} CVE présentes dans le catalogue KEV et {critical} autres CVE critiques sont signalées sur 24 h."
    if levels[0]==0: text+=' Aucune priorité P1 détectée dans les données disponibles ; cela ne prouve pas l’absence de menace.'
    if s['good']<s['total']: text+=f" Attention : {s['total']-s['good']} source(s) ne passent pas les contrôles de collecte."
    action=('Examiner d’abord les CVE du catalogue KEV, puis les autres P2.' if levels[0] else 'Examiner les CVE critiques en premier, puis les autres P2.' if critical else 'Examiner les P2 et qualifier les CVE dont la gravité reste inconnue.')
    action+=' Confirmer les produits, versions et correctifs auprès des éditeurs ; aucun inventaire privé n’est utilisé.'
    items=[(levels[0],'Exploitation connue (KEV)','bad'),(critical,'Autres CVE critiques','warn'),(len(s['recent']),'CVE signalées',''),(f"{s['good']}/{s['total']}",'Sources contrôlées OK','ok' if s['good']==s['total'] else 'warn'),(len(s['events']) if s['comparable'] else 'N/D','Aggravations observées','warn')]
    return '<section class="panel"><h2>Synthèse décisionnelle · 24 h</h2><div class="grid">'+''.join(f'<div class="kpi"><span class="num {c}">{n}</span><small>{label}</small></div>' for n,label,c in items)+'</div><p>'+esc(text)+'</p>'+advice(action)+'<div class="radar-actions"><a class="back" href="./center.html?priority=P1#cves">Examiner les KEV</a><a class="back" href="./center.html?severity=critical#cves">Examiner les CVE critiques</a><a class="back" href="#quality">Qualité documentaire</a></div></section>'


def render(s):
    recent=s['recent']; health=s['health']; radar=s['radar']; eps=s['epss']; confidence=s['confidence']; levels=[sum(r['priority']==i for r in recent) for i in range(4)]
    out=['<!doctype html><html lang="fr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="theme-color" content="#0b1220"><meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\' \'self\'; script-src \'self\'; base-uri \'none\'; form-action \'none\'"><title>VIGIROK · Anticipation</title><style>'+CSS+'</style><link rel="stylesheet" href="./radar.css"><script defer src="./radar.js"></script></head><body><main><header><a class="back" href="./center.html">← Centre de décision</a><p class="eyebrow">VIGIROK / V5.0 RC3</p><h1>Radar &amp; anticipation</h1><p class="muted">Veille publique autonome · génération '+esc(local(s['now']))+' (Paris) · collecte '+esc(local(s['last_run']))+'</p></header>']
    out.append('<nav class="nav radar-nav" aria-label="Navigation radar">'+''.join(f'<a href="#{a}">{b}</a>' for a,b in [('overview','Synthèse'),('radar','Technologies'),('bulletin','Bulletin 24 h'),('coverage','Sources'),('quality','Qualité'),('signals','Signaux'),('changes','Évolutions'),('contradictions','Divergences')])+'</nav>')
    out.append('<div id="overview" class="radar-screen">')
    if s['good']<s['total'] or not eps.get('ok') or not s['comparable']:
        out.append('<p class="notice">'+('Collecte à vérifier : au moins une source présente une anomalie. ' if s['good']<s['total'] else '')+('EPSS indisponible : aucune estimation récente utilisée. ' if not eps.get('ok') else '')+('Pas assez de recul pour mesurer les aggravations de façon fiable. ' if not s['comparable'] else '')+'Ces résultats ne prouvent pas l’absence de menace.</p>')
    maturity=s['maturity']; plan=s['coverage_plan']; quality=s['quality']; pressure=s['pressure']
    out.append(synthesis(s,levels))
    if s['perimeter_changed']: out.append('<p class="notice">Le périmètre des sources a changé : la comparaison des tendances repart sur le nouveau périmètre. Les anciennes publications et aggravations conservées en cache ne sont pas effacées.</p>')
    out.append('<section class="panel"><h2>Comprendre la situation en un coup d’œil</h2><p>Chaque indicateur explique le résultat et l’action à envisager. Aucun de ces chiffres ne mesure la sécurité réelle de votre système.</p><div class="grid decision-grid">'+decision_cards(s)+'</div>')
    out.append(expert('<p>EPSS (enrichissement distinct) : '+('disponible, daté du '+esc(eps.get('date')) if eps.get('ok') else 'indisponible ou périmé')+' · '+str(s['epss_covered'])+'/'+str(s['cves'])+' CVE avec une estimation valide. Autotests : '+('OK' if s['tests_ok'] else 'échec')+'.</p>','EPSS et contrôles automatiques'))
    out.append(expert('<p><strong>Repères :</strong> CVE = identifiant unique d’une vulnérabilité ; CVSS = note de gravité technique sur 10 ; KEV = catalogue de failles dont l’exploitation est connue de la CISA ; EPSS = estimation de la probabilité d’exploitation dans les 30 jours à l’échelle de la population, pas de votre système.</p>','Comprendre les sigles CVE, CVSS, KEV et EPSS'))
    out.append('</section></div><section class="panel radar-screen" id="bulletin"><h2>Bulletin décisionnel · 24 heures glissantes</h2><p>Les vulnérabilités signalées ou mises à jour dans les dernières 24 heures sont regroupées par identifiant CVE, sans compter deux fois la même faille. Les priorités sont générales : elles ne prouvent pas que vos équipements sont concernés.</p><p class="advice"><strong>Action recommandée :</strong> examiner les P1 en premier, puis les P2 ; vérifier les produits et versions auprès des éditeurs.</p>'+expert('<p>CVE dédupliquées, avis CERT-FR comptés séparément. NVD peut republier une ancienne CVE ; KEV indique un ajout au catalogue, pas la date initiale d’exploitation ; les dates sans heure sont traitées à minuit UTC, donc les fenêtres horaires sont approximatives pour ces données. Priorités externes, sans inventaire du SI.</p>')+'')
    if recent:
        out.append(f'<p><strong>À retenir :</strong> {levels[0]} vulnérabilité(s) à examiner en premier (P1), {levels[1]} à examiner prioritairement (P2), {levels[2]} à qualifier (NQ), {levels[3]} à surveiller (P3). Ces nombres concernent les publications observées, pas des failles constatées sur vos équipements.</p>')
    if not recent: out.append('<p>Aucune CVE récente trouvée dans les données disponibles ; ce résultat dépend de la couverture ci-dessous.</p>')
    for idx,label in enumerate(['P1 · Exploitation connue (catalogue KEV)','P2 · Examen prioritaire (CVSS ≥ 7 ou EPSS ≥ 10 %)','NQ · Gravité à qualifier','P3 · Surveillance']):
        subset=[r for r in recent if r['priority']==idx]
        out.append(f'<details {"open" if idx==0 else ""}><summary>{label} — {len(subset)}</summary>')
        for r in subset[:12]:
            out.append('<article class="item"><h3>'+esc(r['cve'])+' · '+esc(r['title'])+'</h3><span class="tag">'+esc(r['kind'])+'</span><span class="tag">CVSS NVD '+score(r['score'])+'</span><span class="tag">EPSS '+pct(r['epss'])+'</span><p class="muted">'+esc(local(r['date']))+' · '+esc(', '.join(r['tech']) or 'Technologie à qualifier')+'</p>')
            if not r['fr']: out.append('<small>Texte source non encore traduit.</small>')
            out.append('<p><strong>Pourquoi cette priorité ?</strong> '+esc(priority_reason(r))+'</p>')
            if r['description']: out.append('<p>'+esc(r['description'][:800])+'</p>')
            if r['action']: out.append('<p><strong>Action publiée :</strong> '+esc(r['action'][:700])+'</p>')
            else: out.append('<p><strong>Action proposée :</strong> vérifier l’applicabilité, les versions et le correctif dans le bulletin éditeur.</p>')
            if r['changes']: out.append('<p class="warn">'+esc(' ; '.join(r['changes']))+'</p>')
            if r['title_original'] and r['title_original']!=r['title']: out.append('<small>Original : '+esc(r['title_original'])+'</small><br>')
            out.append(link(r['url'],'Fiche source')+' · '+link(r['kev_url'],'Catalogue KEV') if r['kev_url'] else link(r['url'],'Fiche source'))
            out.append('<p><a class="back" href="./center.html?cve='+esc(r['cve'])+'#cves">Consulter la fiche opérationnelle</a></p></article>')
        out.append('<p><a class="back" href="./center.html?priority='+ORDER[idx]+'#cves">Voir toutes les '+str(len(subset))+' CVE de cette priorité</a></p></details>')
    out.append('<details><summary>Alertes et avis CERT-FR datés des dernières 24 h — '+str(len(s['bulletins']))+'</summary>')
    for r in s['bulletins']: out.append('<article class="item">'+link(r.get('url'),r.get('title'))+'<br><small>'+esc(r.get('kind'))+' · '+esc(local(r.get('date')))+'</small></article>')
    out.append('</details><details><summary>Bulletins directs des nouveaux éditeurs et distributions — '+str(len(s['editor_recent']))+'</summary><p>Publications datées des dernières 24 heures, y compris sans CVE extraite. Elles peuvent concerner les mêmes vulnérabilités que le bulletin ci-dessus.</p>')
    for r in s['editor_recent']:
        out.append('<article class="item">'+link(r.get('url'),r.get('title_fr') or r.get('title'))+'<br><small>'+esc(r['source'])+' · '+esc(local(r.get('date')))+'</small><p>'+esc(', '.join(r.get('cves',[])) or 'CVE non extraite : consulter le bulletin original.')+'</p></article>')
    out.append('</details></section><section class="panel radar-screen" id="coverage"><h2>Angles morts & fiabilité de collecte</h2><p>Ce tableau montre quelles sources fonctionnent et lesquelles nécessitent une vérification. Une source est considérée comme opérationnelle si elle a fourni des données il y a moins de trois heures, sans anomalie signalée. Un volume inhabituel peut indiquer un problème de collecte ou une variation réelle des publications.</p>'+advice('Vérifier les lignes signalées en orange, puis consulter directement les sources concernées.' if s['good']<s['total'] else 'Aucune source à dépanner selon les contrôles actuels ; poursuivre la surveillance.')+expert('<p>Fiabilité : proportion des flux configurés déclarés frais (≤ 3 h), sans erreur ni avertissement, avec volume renseigné et non nul. Sans données, la collecte est signalée comme non fiable ; les autotests sont affichés séparément. La disponibilité technique ne garantit ni l’exhaustivité ni la protection.</p><p>Disponibilité déclarée '+pct(s['availability'])+' · champs élémentaires présents '+pct(s['format_ratio'])+' · tests '+('OK' if s['tests_ok'] else 'échec')+'. Après cinq collectes valides, une variation de volume au-delà d’un facteur quatre par rapport à la médiane des 24 dernières est signalée (seuil expérimental).</p><p>Exemple : si une source fournit habituellement 100 publications, moins de 25 ou plus de 400 déclenchent un contrôle. Les seuils ne sont pas une preuve de panne.</p>')+'<div class="tablewrap"><table><thead><tr><th>Source</th><th>État</th><th>Date de collecte indiquée</th><th>Publications reçues</th></tr></thead><tbody>')
    for r in health: out.append(f'<tr><td>{esc(r["name"])}</td><td class="{"ok" if r["status"]=="Collecte déclarée OK" else "warn"}">{esc(r["status"])}<br><small>{esc(r["warning"])}</small></td><td>{esc(local(r["time"]))}</td><td>{r["count"] if isinstance(r["count"],int) else "N/D"}</td></tr>')
    tr=s['translation']; out.append('</tbody></table></div>')
    if isinstance(tr,dict) and isinstance(tr.get('total'),int):
        out.append('<p>Traduction intégrale des publications hors CERT-FR : '+esc(tr.get('complete',0))+'/'+esc(tr['total'])+(' · incident de traduction signalé' if tr.get('error') else '')+'. Les textes originaux restent disponibles.</p>')
    else: out.append('<p>État du moteur de traduction non remonté par cette collecte.</p>')
    out.append('<p>EPSS : '+('disponible' if eps.get('ok') else 'indisponible')+' · date '+esc(eps.get('date') or 'N/D')+' · '+str(s['epss_covered'])+'/'+str(s['cves'])+' CVE avec score utilisable. '+link('https://www.first.org/epss/','Méthode FIRST')+'.</p><p>Sources éditeurs non raccordées directement : leur couverture dépend des agrégateurs. Aucun contrôle indépendant de l’exhaustivité des flux.</p></section>')
    out.append('<section class="panel radar-screen" id="quality"><h2>Couverture et qualité des preuves</h2><p>Voici les sources directement surveillées et celles qui restent à ajouter. Une source non raccordée peut être partiellement couverte par un autre flux, mais ce n’est pas garanti.</p>'+advice('Ajouter en priorité les canaux qui comptent le plus pour votre veille.')+expert('<p>Plan public de référence : '+str(plan['total'])+' canaux choisis pour ce prototype, sans lien avec un inventaire réel. Les canaux non raccordés peuvent être couverts indirectement par les agrégateurs ; leur exhaustivité n’est pas évaluée.</p>')+'<div class="tablewrap"><table><thead><tr><th>Canal de référence</th><th>Raccordement</th></tr></thead><tbody>')
    for name in PLAN:
        out.append(f'<tr><td>{esc(name)}</td><td>{"Raccordé" if name in plan["connected"] else "Non raccordé directement"}</td></tr>')
    out.append('</tbody></table></div><h3>Qualité documentaire · CVE du bulletin 24 h</h3><p>Ce tableau indique les informations disponibles pour décider quoi faire. Les versions structurées et mesures publiées sont recherchées progressivement auprès des sources officielles ; vérifier les détails dans le centre de décision.</p>'+advice('Compléter les informations manquantes avant de planifier une correction.')+expert('<p>Le premier indicateur compte les CVE réunissant les quatre premiers champs ; les indicateurs complémentaires distinguent les critères CPE NVD et les liens étiquetés Patch, qui ne prouvent pas à eux seuls une version corrigée. Aucune pondération ni note de risque calculée. Une action publiée ne prouve pas qu’un correctif existe ou a été appliqué.</p>')+'<div class="tablewrap"><table><thead><tr><th>Champ</th><th>Présence</th></tr></thead><tbody>')
    for label,count in quality['fields']+quality.get('extra_fields',[]):
        out.append(f'<tr><td>{esc(label)}</td><td><strong>{count}/{quality["n"]}</strong> · {pct(count/quality["n"]) if quality["n"] else "N/D"}<progress aria-label="{esc(label)}" max="{max(1,quality["n"])}" value="{count}"></progress></td></tr>')
    out.append('</tbody></table></div></section>')
    out.append('<section class="panel radar-screen" id="radar"><h2>Radar d’activité par technologie</h2><p>Le radar compte les CVE distinctes par famille de technologies et indique combien sont P1 ou P2. Il ne mesure pas le nombre d’attaques.</p>'+advice('Examiner en premier les familles les plus signalées ; vérifier leur pertinence pour vos équipements.')+expert('<p>Total global : '+str(pressure[0])+' CVE distinctes sur les données disponibles des 7 derniers jours. </p><p>Aucun coefficient ni score composite. Une CVE par domaine ; une CVE peut relever de plusieurs domaines. Le total global déduplique ces domaines. La dernière activité connue peut déplacer une CVE entre périodes ; ce n’est ni une mesure d’incidents ni une probabilité d’attaque.</p>')+'')
    out.append(expert(f'<p>Historique observé depuis le {esc(local(dt.datetime.fromtimestamp(maturity["first"]*3600,UTC).isoformat()))} · {maturity["recent"]}/168 créneaux valides récents · {maturity["previous"]}/168 précédents · plus longue lacune : {maturity["gap"]} h.</p><p class="muted">Comparaison autorisée après 14 jours de suivi, au moins 90 % de créneaux valides dans chacune des deux semaines et aucune lacune de plus de 6 h. Seuils expérimentaux. La perte du cache fait perdre ces preuves historiques.</p>'))
    if not maturity['ready']:
        out.append('<p class="notice">Comparaison suspendue : nous n’avons pas encore assez de collectes fiables pour dire si l’activité augmente ou diminue. Les volumes affichés restent utiles pour repérer les sujets à examiner.</p>')
    else:
        out.append(f'<p>Activité globale : {pressure[0]} CVE sur 7 jours contre {pressure[1]} précédemment. Variation brute : {pressure[0]-pressure[1]:+d} CVE.</p>')
    maxv=max((max(a[:2]) if maturity['ready'] else a[0] for a in radar.values()),default=1) or 1
    out.append('<div class="tech-grid">')
    for tech,a in sorted(radar.items(),key=lambda x:-x[1][0]):
        out.append(f'<div class="item"><div class="row"><strong>{esc(tech)}</strong><small>{a[2]} CVE P1/P2</small></div><div class="row"><small>7 jours (données disponibles)</small><strong>{a[0]} CVE</strong></div><div class="bar"><span style="width:{100*a[0]/maxv:.2f}%"></span></div>')
        if maturity['ready']:
            out.append(f'<div class="row"><small>7 jours précédents · {a[3]} P1/P2</small><strong>{a[1]} CVE</strong></div><div class="bar old"><span style="width:{100*a[1]/maxv:.2f}%"></span></div>')
        else: out.append('<small>7 jours précédents : N/D</small>')
        out.append('</div>')
    out.append('</div>')
    if not radar: out.append('<p>Pas assez de données datées.</p>')
    out.append('</section><section class="panel radar-screen" id="signals"><h2>Signaux à examiner</h2><p>Cette rubrique attire votre attention sur des publications inhabituelles ou des vulnérabilités dont l’exploitation est estimée plus probable. Ce sont des pistes à vérifier, pas des attaques annoncées.</p>'+advice('Lire les sources associées et rechercher une confirmation officielle.')+expert('<p>Heuristiques, pas des prédictions de zero-day. EPSS estime l’exploitation dans les 30 jours à l’échelle de la population, pas le risque propre à une organisation. Seuil de 10 % choisi pour ce prototype. Affichage limité à 100 signaux.</p>')+'')
    for x in s['signals'][:100]: out.append('<article class="item"><span class="tag warn">'+esc(x['label'])+'</span><p>'+link(x['url'],x['title'])+'</p><small>'+esc(x['evidence'])+'</small></article>')
    if not s['signals']: out.append('<p>Aucun signal particulier détecté par les contrôles actuels. Cela ne garantit pas l’absence de menace.</p>')
    out.append(f'<p class="muted">{len(s["signals"])} signaux au total (plusieurs signaux peuvent concerner une CVE).</p></section><section class="panel radar-screen" id="changes"><h2>Aggravations & historique observé</h2><p>Cette rubrique signale les failles connues devenues plus préoccupantes depuis une collecte précédente : exploitation confirmée, gravité revue à la hausse ou probabilité d’exploitation en augmentation.</p>'+advice('Réexaminer la priorité des alertes concernées et vérifier les mesures prévues.')+expert('<p>Comparaison entre collectes rapprochées : ajout KEV, augmentation CVSS à version et émetteur identiques, hausse EPSS ≥ 10 points. Aucune aggravation inférée lors d’une initialisation ou si une source requise est dégradée. Historique du radar sur 30 jours, conservé dans la mémoire publique en production et dépendant du cache en développement.</p>')+'')
    if not s['history']: out.append('<p>Pas encore d’aggravation historisée. Une absence de données antérieures n’équivaut pas à une absence de changement.</p>')
    for x in reversed(s['history'][-150:]): out.append('<article class="item">'+link(x['url'],x['cve']+' · '+x['title'])+'<p class="warn">'+esc(' ; '.join(x['changes']))+'</p><small>Observé le '+esc(local(x['time']))+'</small></article>')
    out.append('</section><section class="panel radar-screen" id="contradictions"><h2>Divergences & limites de preuve</h2><p>Lorsque des organismes attribuent des notes de gravité différentes à une même faille, VIGIROK les signale. Cela ne signifie pas automatiquement qu’une source a tort.</p>'+advice('Consulter les deux évaluations et leurs conditions avant de retenir une priorité.')+expert('<p>Le module compare les scores CVSS de même version provenant d’émetteurs distincts tels que référencés par NVD. Une différence peut refléter un contexte ou un vecteur différent, pas nécessairement une erreur. Les plages de versions enrichies sont consultables dans le centre de décision ; leur comparaison entre éditeurs et les affirmations d’exploitation ne sont pas automatisées. CVE disposant de métriques détaillées : '+str(s['metrics_covered'])+'/'+str(s['cves'])+'. L’absence de signal ne signifie pas accord des sources.</p>'))
    for x in s['divergences']: out.append('<article class="item">'+link(x['url'],x['cve'])+'<p>'+esc(x['text'])+'</p></article>')
    if not s['divergences']: out.append('<p>Aucune différence de score détectée parmi les évaluations comparables disponibles. Cela ne garantit pas que toutes les sources sont d’accord.</p>')
    out.append('</section><footer>VIGIROK V5.0 · Informations publiques uniquement. Traductions automatiques à vérifier auprès des sources. Ne pas utiliser pour conclure à l’exposition réelle d’un SI. Les décisions et corrections nécessitent une validation technique. Le présent rapport est régénéré lors des collectes ; vérifiez son horodatage.</footer></main></body></html>')
    return ''.join(out)

def selftest():
    now=dt.datetime(2026,1,2,12,tzinfo=UTC); t=now.isoformat(); c='CVE-2026-1234'
    src={n:{'ok':True,'time':t,'count':2} for n in CORE}
    def row(source,**kw): return dict({'source':source,'title':'<script>test</script>','url':'https://example.org','date':t,'cves':[c],'tech':['Réseau'],'score':9.8,'exploited':True},**kw)
    data={'sources':src,'configured':list(CORE),'items':[row('NIST – NVD',published=t),row('CERT-FR',cves=[c,'CVE-2026-5678'])],'last_run':t}
    a,b=build(data,{},now,{'ok':False}); assert a['confidence']==100 and len(a['recent'])==2 and not a['events']; assert sum(r['kev'] for r in a['recent'])==0; assert next(r for r in a['recent'] if r['cve'].endswith('5678'))['score'] is None
    assert '<script>test</script>' not in render(a)
    data['items'].append(row('CISA – KEV')); a,b2=build(data,b,now+dt.timedelta(minutes=1),{'ok':False}); assert len(a['events'])==1 and a['events'][0]['cve']==c
    data['sources']['CISA – KEV']['ok']=False; a,_=build(data,b,now+dt.timedelta(minutes=2),{'ok':False}); assert a['confidence']==80 and not a['events']
    assert link('javascript:alert(1)','x')=='x'
    data['items'][0]['cvss_metrics']=[{'source':'nvd@nist.gov','version':'3.1','score':9.8},{'source':'cna@example.org','version':'3.1','score':7.5},{'source':'cna@example.org','version':'4.0','score':8.0}]
    a,_=build(data,{},now,{'ok':False}); assert len(a['divergences'])==1 and '3.1' in a['divergences'][0]['text']
    a,_=build(data,{'volumes':{'CERT-FR':[100]*5}},now,{'ok':False}); assert any(x['status'].startswith('Volume atypique') for x in a['health'])
    # A perfect collection score must not imply perfect coverage or maturity.
    clean={'sources':src,'configured':list(CORE),'items':[row('NIST – NVD',published=t)],'last_run':t}
    for item_src in src.values(): item_src['ok']=True
    a,st=build(clean,{},now,{'ok':False}); assert a['confidence']==100 and a['coverage_plan']['score']==round(100*len(CORE)/len(PLAN))
    assert a['maturity']['good']==1 and not a['maturity']['ready'] and 'Comparaison suspendue' in render(a)
    assert a['quality']['score']==0 and a['quality']['fields'][2][1]==0
    assert a['pressure']==[1,0]
    a,st2=build(clean,st,now+dt.timedelta(minutes=1),{'ok':True,'date':'2025-12-01','values':{c:.8}})
    assert a['maturity']['good']==1 and not a['epss']['ok'] and a['epss_covered']==0
    # 14 days of actual valid hours, a long hole, and two runs in the same hour.
    slot=int(now.timestamp()//3600)
    full={'first_observed_hour':slot-335,'observed_hours':{str(x):True for x in range(slot-335,slot)}}
    m,_=history_maturity(full,now,True); assert m['ready'] and m['good']==336
    for x in range(slot-30,slot-20): full['observed_hours'].pop(str(x))
    m,_=history_maturity(full,now,True); assert not m['ready'] and m['gap']==10
    m,_=history_maturity(full,now,False); assert not m['ready']
    empty,_=build({'items':[],'sources':{},'configured':list(CORE)}, {},now,{'ok':False})
    assert empty['quality']['score'] is None and empty['confidence']==0 and 'N/D' in render(empty)
    # A CVE with several technology tags counts once in global pressure.
    clean['items'][0]['tech']=['Réseau','Linux']; a,_=build(clean,{},now,{'ok':False})
    assert a['pressure'][0]==1 and sum(x[0] for x in a['radar'].values())==2
    # Do not report CVSS increases across different versions/issuers.
    clean['items'][0]['cvss_metrics']=[{'source':'example.org','version':'3.1','score':7.0}]
    _,oldstate=build(clean,{},now,{'ok':False})
    clean['items'][0]['cvss_metrics']=[{'source':'example.org','version':'4.0','score':9.8}]
    a,_=build(clean,oldstate,now+dt.timedelta(minutes=1),{'ok':False}); assert not a['events']
    clean['items'][0]['cvss_metrics']=[{'source':'example.org','version':'3.1','score':8.0}]
    a,_=build(clean,oldstate,now+dt.timedelta(minutes=1),{'ok':False}); assert len(a['events'])==1
    # Expanded perimeter requires a new comparison period, without losing event history.
    expanded={**clean,'configured':list(CORE)+['Cisco PSIRT']}
    a,newstate=build(expanded,oldstate,now,{'ok':False})
    assert a['perimeter_changed'] and not a['maturity']['ready'] and newstate['pressure_perimeter']==sorted(expanded['configured'])
    assert 'Synthèse décisionnelle' in render(a) and 'Pourquoi cette priorité ?' in render(a)
    assert 'à qualifier' in priority_reason({'kev':False,'score':None})
    print('Autotests V5.0 : OK')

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
        nav='<div id="cw-anticipation" style="padding:12px;margin:12px auto;max-width:1100px"><a href="./anticipation.html" style="display:block;padding:14px;border:1px solid #5eead4;border-radius:12px;color:#5eead4;text-decoration:none;font-weight:bold">✦ VIGIROK V5.0 · Radar, bulletin et anticipation →</a></div>'
        text,n=re.subn(r'(<main\b[^>]*>)',lambda m:m.group(0)+nav,text,count=1,flags=re.I)
        if not n: text,n=re.subn(r'(<body\b[^>]*>)',lambda m:m.group(0)+nav,text,count=1,flags=re.I)
        if not n: raise ValueError('Point insertion index non trouvé')
        index.write_text(text,encoding='utf-8')
    save(ROOT/'.anticipation-view.json',stats)
    save(CACHE,state)
    print(f'V5.0 : {len(stats["recent"])} CVE récentes, {len(stats["events"])} aggravations, {stats["good"]}/{stats["total"]} sources déclarées OK')
if __name__=='__main__': main()
