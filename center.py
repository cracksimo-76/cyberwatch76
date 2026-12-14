"""VIGIROK 5: decision center, public-only memory and auditable rules."""
import collections, datetime as dt, json, os, sys, hashlib, shutil, re
from pathlib import Path
from anticipation import stamp, number, health, save, load, CVE, UTC, eps_fresh
from enrich import enrich
from intelligence import collect_intelligence
from history_rules import SCHEMA, comparable as can_compare, kev_additions, retained_events
ROOT=Path(__file__).resolve().parent; SITE=ROOT/'site'; CACHE=ROOT/'.cache'/'v5-memory.json'

def cards_from(data,eps,now):
    groups=collections.defaultdict(list)
    for r in data['items']:
        for c in set(r.get('cves',[])):
            if CVE.fullmatch(c): groups[c].append(r)
    good={s['name'] for s in health(data,now,{}) if s['status']=='Collecte déclarée OK'}
    es=eps.get('values',{}) if eps_fresh(eps,now) else {}
    result=[]
    for c,rows in groups.items():
        n=next((r for r in rows if r['source']=='NIST – NVD' and r['cves']==[c]),None)
        k=next((r for r in rows if r['source']=='CISA – KEV' and r['cves']==[c]),None)
        rep=n or k or max(rows,key=lambda r:r.get('date') or '')
        score=number(n.get('score')) if n else None; e=number(es.get(c),1)
        latest=max((t for r in rows if (t:=stamp(r.get('date'))) and t<=now+dt.timedelta(minutes=5)),default=None)
        recent=bool(latest and now-dt.timedelta(days=1)<=latest<=now)
        week=bool(latest and now-dt.timedelta(days=7)<=latest<=now)
        if k: p='P1'; reason='Présence dans le catalogue CISA KEV ; exploitation connue.'
        elif score is not None and score>=9: p='P2'; reason='CVSS NVD critique (≥ 9).'
        elif score is not None and score>=7: p='P2'; reason='CVSS NVD élevé (≥ 7).'
        elif e is not None and e>=.1: p='P2'; reason='EPSS ≥ 10 % : probabilité estimée, seuil local de vigilance, pas une preuve.'
        elif score is None: p='NQ'; reason='Gravité non qualifiée par NVD ; vérifier les avis.'
        else: p='P3'; reason='CVSS inférieur à 7 sans autre critère de priorité détecté.'
        result.append(dict(cve=c,title=rep.get('title_fr') or rep.get('title') or c,description=rep.get('description_fr') or rep.get('description') or '',original=rep.get('description') or '',translated=bool(rep.get('description_fr')) or rep['source']=='CERT-FR',score=score,metrics=(n or {}).get('cvss_metrics',[]),epss=e,epss_date=eps.get('date') if e is not None else None,kev=bool(k),kev_date=(k or {}).get('date'),ransomware=(k or {}).get('ransomware',''),priority=p,reason=reason,date=latest.isoformat() if latest else '',recent=recent,week=week,tech=sorted({t for r in rows for t in r.get('tech',[])}),sources=[{'name':r['source'],'url':r.get('url',''),'title':r.get('title_fr') or r.get('title'),'date':r.get('date'),'fresh':r['source'] in good,'scope':'CVE unique' if r.get('cves')==[c] else 'Bulletin multi-CVE','editor_ref_url':r.get('editor_ref_url','')} for r in sorted(rows,key=lambda r:r.get('date') or '',reverse=True)[:25]],action=(k or {}).get('action_fr') or (k or {}).get('action') or '',nvd_config=(n or {}).get('nvd_configurations',[])))
    result.sort(key=lambda c:c['date'],reverse=True); result.sort(key=lambda c:('P1','P2','NQ','P3').index(c['priority']))
    return result,good

def digest(x): return hashlib.sha256(json.dumps(x,sort_keys=True,ensure_ascii=False).encode()).hexdigest()
def memory(cards,old,good,now):
    prior=old.get('records',{}); new={}; events=[]; comparable=can_compare(old,now)
    catalog={c['cve']:c.get('kev_date') for c in cards if c['kev']}
    additions=kev_additions(catalog,old,good,now)
    for c in cards:
        key=c['cve']; r=c.get('record') or {}; a=prior.get(key,{})
        metrics={str(m.get('version'))+'|'+str(m.get('source')):number(m.get('score')) for m in c['metrics'] if m.get('version') and m.get('source') and number(m.get('score')) is not None}
        x={'kev':c['kev'],'metrics':metrics,'epss':c['epss'],'epss_date':c['epss_date'],'record_hash':digest(r) if r else None,'affected_hash':digest(r['affected']) if r and 'affected' in r else None,'solution_hash':digest([r.get('solutions'),r.get('workarounds')]) if r else None,'has_solution':bool(r.get('solutions') or r.get('workarounds')),'last_seen':now.isoformat(),'first_seen':a.get('first_seen',now.isoformat())}
        c['first_seen']=x['first_seen']; changes=[]
        if key in additions: changes.append('Nouvelle inscription au catalogue KEV observée (date CISA, précision au jour)')
        if comparable and a and a.get('last_seen')==old.get('last_run'):
            if 'NIST – NVD' in good and 'NIST – NVD' in old.get('good',[]):
                for m,v in metrics.items():
                    if m in a.get('metrics',{}) and v>a['metrics'][m]: changes.append('Hausse CVSS, même version et émetteur : '+m+f' {a["metrics"][m]} → {v}')
            if c['epss'] is not None and a.get('epss') is not None and c['epss_date']!=a.get('epss_date') and c['epss']-a['epss']>=.1: changes.append('EPSS en hausse de ≥ 10 points de pourcentage')
            if r and not c.get('record_error') and a.get('record_hash') and x['record_hash']!=a['record_hash']:
                changes.append('Fiche officielle CVE modifiée')
                if x['affected_hash']!=a.get('affected_hash'): changes.append('Déclaration des produits ou versions modifiée (sens à vérifier)')
                if x['solution_hash']!=a.get('solution_hash'): changes.append('Mesures publiées modifiées (correctif ou contournement à vérifier)')
        if changes: events.append({'cve':key,'time':now.isoformat(),'changes':changes,'priority':c['priority']})
        c['changes']=changes; new[key]=x
    # Keep absent records without claiming their removal or non-exploitation.
    for k,v in prior.items():
        if k not in new and stamp(v.get('last_seen')) and now-stamp(v['last_seen'])<dt.timedelta(days=90): new[k]=v
    history=[e for e in retained_events(old,'events') if stamp(e.get('time')) and now-stamp(e['time'])<=dt.timedelta(days=90)]
    history=(history+events)[-12000:]
    recent=[c for c in cards if c['recent']]; hour=now.replace(minute=0,second=0,microsecond=0).isoformat(); perimeter=sorted(good)
    snapshots=[s for s in old.get('snapshots',[]) if stamp(s.get('hour')) and now-stamp(s['hour'])<=dt.timedelta(days=90) and s['hour']!=hour]
    snapshots.append({'hour':hour,'recent':len(recent),'kev':sum(c['kev'] for c in recent),'critical':sum(c['score'] is not None and c['score']>=9 and not c['kev'] for c in recent),'healthy':len(good),'configured':len(old.get('configured',[])),'perimeter':perimeter})
    return {'version':1,'history_schema':SCHEMA,'kev_catalog':catalog if 'CISA – KEV' in good else None,'last_run':now.isoformat(),'good':perimeter,'records':new,'events':history,'snapshots':snapshots,'notified':old.get('notified',{}),'pending_alerts':old.get('pending_alerts',{})},events,comparable

def write_site(payload):
    # Keep full payload out of Pages; reports and notifications consume it locally.
    save(ROOT/'.center-full.json',payload)
    directory=SITE/'cve-details'
    if directory.exists(): shutil.rmtree(directory)
    directory.mkdir(parents=True)
    compact=[]
    for i,c in enumerate(payload['cards']):
        shard=i//40
        keys=('cve','title','score','epss','kev','priority','reason','date','recent','week','tech')
        row={k:c[k] for k in keys};row['shard']=shard
        row['products']=' '.join(str(x.get(k,'')) for x in (c.get('record') or {}).get('affected',[]) for k in ('vendor','product','packageName'))[:500]
        compact.append(row)
    for i in range(0,len(payload['cards']),40):
        save(directory/f'{i//40}.json',{'generated':payload['generated'],'cards':payload['cards'][i:i+40]})
    save(SITE/'center.json',{**payload,'cards':compact})

def cert_observations(data,old,good,now,comparable):
    previous=old.get('cert_seen',{})
    known={k:v for k,v in previous.items() if stamp(v) and now-stamp(v)<=dt.timedelta(days=90)}
    new=[]
    for r in data['items']:
        if r.get('source')!='CERT-FR' or r.get('kind') not in ('Alerte CERT-FR','Avis CERT-FR'):continue
        match=re.fullmatch(r'https://(?:www\.)?cert\.cyber\.gouv\.fr/(?:alerte|avis)/(CERTFR-\d{4}-(?:ALE|AVI)-\d+)/?',r.get('url',''),re.I)
        date=stamp(r.get('date'))
        if not match or not date or date>now or now-date>dt.timedelta(days=90):continue
        key=match[1].upper()
        if comparable and 'cert_seen' in old and 'CERT-FR' in good and 'CERT-FR' in old.get('good',[]) and key not in previous and now-date<=dt.timedelta(days=1):
            new.append({'id':key,'kind':r['kind'],'date':date.isoformat()})
        known[key]=date.isoformat()
    return known,new

def run(offline=False):
    data=load(SITE/'data.json',{}); assert isinstance(data.get('items'),list) and 'sources' in data
    now=dt.datetime.now(UTC); ant=load(ROOT/'.cache'/'anticipation-v1.json',{}); old=load(CACHE,{})
    cards,good=cards_from(data,ant.get('epss',{}),now); info=enrich(cards,now,offline)
    intelligence=collect_intelligence(now,offline)
    state,events,comparable=memory(cards,old,good,now)
    state['cert_seen'],new_cert=cert_observations(data,old,good,now,comparable)
    state['configured']=data.get('configured',[]); state['snapshots'][-1]['configured']=len(state['configured'])
    recent=[c for c in cards if c['recent']]; sources=health(data,now,{})
    # explicit coverage per field, never an invented completeness score
    audit={'sources':sources,'good':len(good),'total':len(sources),'translation':data.get('translation_fr',{}),'enrichment':info,'recent_records':sum(bool(c['record']) for c in recent),'recent_affected':sum(any(x.get('versions') for x in (c['record'] or {}).get('affected',[])) for c in recent),'recent_measures':sum(bool((c['record'] or {}).get('solutions') or (c['record'] or {}).get('workarounds') or c['action']) for c in recent),'baseline':comparable,'history_hours':len(state['snapshots']),'epss_fresh':eps_fresh(ant.get('epss',{}),now)}
    payload={'version':'5.0','release':'RC3','generated':now.isoformat(),'collection':data.get('last_run'),'counts':{'recent':len(recent),'kev':sum(c['kev'] for c in recent),'critical':sum(c['score'] is not None and c['score']>=9 and not c['kev'] for c in recent),'p2':sum(c['priority']=='P2' for c in recent),'unknown':sum(c['priority']=='NQ' for c in recent)},'audit':audit,'events':state['events'],'new_events':events,'snapshots':state['snapshots'],'cards':cards,'technologies':data.get('technologies',[]),'campaigns':[{'title':r.get('title_fr') or r.get('title'),'url':r.get('url'),'source':r['source'],'date':r.get('date')} for r in data['items'] if r['source'] in ('CERT-FR','CERT-EU') and any(w in (r.get('title','')+' '+r.get('description','')).lower() for w in ('ransomware','rançongiciel','campagne','campaign'))][:60]}
    payload['intelligence']=intelligence
    payload['new_cert']=new_cert
    write_site(payload); save(CACHE,state)
    print(f'V5 : {len(cards)} CVE, {len(recent)} sur 24 h, {len(events)} changements, {len(good)} sources OK')
    return payload
if __name__=='__main__': run('--offline' in sys.argv)
