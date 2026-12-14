"""Public strategic intelligence feeds, separate from vulnerability statistics."""
import datetime as dt, concurrent.futures as cf, urllib.parse
from pathlib import Path
from collect import fetch, rss
from anticipation import load, save, stamp, UTC

ROOT=Path(__file__).resolve().parent
CACHE=ROOT/'.cache'/'intelligence.json'
FEEDS={
    'CERT-FR — Menaces cyber': ('https://cert.cyber.gouv.fr/cti/feed/', 'cert.cyber.gouv.fr', '/cti/'),
    'CERT-EU — Threat intelligence': ('https://cert.europa.eu/publications/threat-intelligence-rss', 'cert.europa.eu', '/publications/threat-intelligence/'),
}

def parse(name,raw,now):
    url,host,prefix=FEEDS[name]
    rows=[]
    for r in rss(name,raw):
        u=urllib.parse.urlparse(r['url']);d=stamp(r.get('date'))
        if u.scheme!='https' or u.hostname not in (host,'www.'+host) or not u.path.startswith(prefix) or not d or d>now+dt.timedelta(minutes=5): continue
        rows.append({'source':name,'title':r['title'],'url':r['url'],'date':d.isoformat(),'lang':'fr' if name.startswith('CERT-FR') else 'en'})
    if not rows: raise ValueError('No valid dated publications in intelligence feed')
    return rows

def collect_intelligence(now,offline=False):
    old=load(CACHE,{})
    items={r['url']:r for r in old.get('items',[]) if stamp(r.get('date')) and now-stamp(r['date'])<=dt.timedelta(days=90)}
    statuses=[]
    if offline:
        return {'items':sorted(items.values(),key=lambda x:x['date'],reverse=True),'sources':[{'name':name,'status':'Non vérifié (mode hors ligne)','count':None,'time':None} for name in FEEDS]}
    with cf.ThreadPoolExecutor(max_workers=2) as pool:
        future={pool.submit(lambda n:parse(n,fetch(FEEDS[n][0]),now),name):name for name in FEEDS}
        for f in cf.as_completed(future):
            name=future[f]
            try:
                rows=f.result()
                for r in rows:
                    if now-stamp(r['date'])<=dt.timedelta(days=90):items[r['url']]=r
                statuses.append({'name':name,'status':'Collecte déclarée OK','count':len(rows),'time':now.isoformat()})
            except Exception:
                statuses.append({'name':name,'status':'Indisponible — anciennes publications éventuellement conservées','count':None,'time':None})
    result={'items':sorted(items.values(),key=lambda x:x['date'],reverse=True)[:120],'sources':sorted(statuses,key=lambda x:x['name'])}
    save(CACHE,result)
    for s in result['sources']:print('Renseignement cyber:',s['name'],s['status'],s['count'])
    return result
