"""Public CVE records, bounded requests, provenance and explicit unknowns."""
import concurrent.futures as cf, datetime as dt, io, json, os, re, urllib.request, zipfile
from pathlib import Path
from anticipation import stamp, number, save, load, CVE, UTC
ROOT=Path(__file__).resolve().parent
CACHE=ROOT/'.cache'/'v5-enrichment.json'

def text_entries(obj,key):
    return [{'lang':str(x.get('lang','')),'value':str(x.get('value',''))[:3000]} for x in obj.get(key,[]) if isinstance(x,dict) and x.get('value')][:12]

def parse_record(raw,cve):
    meta=raw.get('cveMetadata',{})
    if meta.get('cveId')!=cve or meta.get('state') not in ('PUBLISHED','REJECTED'): raise ValueError('CVE record mismatch')
    cna=raw.get('containers',{}).get('cna',{})
    publisher=cna.get('providerMetadata',{}).get('shortName') or 'CNA'
    url='https://www.cve.org/CVERecord?id='+cve
    affected=[]
    for a in cna.get('affected',[])[:60]:
        versions=[]
        for v in a.get('versions',[])[:60]:
            if not isinstance(v,dict): continue
            versions.append({k:v[k] for k in ('version','lessThan','lessThanOrEqual','status','versionType','changes') if k in v})
        affected.append({**{k:a[k] for k in ('vendor','product','packageName','collectionURL','defaultStatus','platforms') if k in a},'versions':versions})
    refs=[{'url':x['url'],'tags':x.get('tags',[])} for x in cna.get('references',[]) if isinstance(x,dict) and str(x.get('url','')).startswith('https://')][:25]
    return {'state':meta['state'],'publisher':publisher,'url':url,'updated':meta.get('dateUpdated'),'affected':affected,'solutions':text_entries(cna,'solutions'),'workarounds':text_entries(cna,'workarounds'),'references':refs,'title':str(cna.get('title',''))[:500]}

def fetch_one(cve):
    # Official public CVE record repository, not a third-party inference service.
    year,num=cve.split('-')[1:]; bucket=(num[:-3] or '0')+'xxx'
    url=f'https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/{year}/{bucket}/{cve}.json'
    req=urllib.request.Request(url,headers={'User-Agent':'VIGIROK/5 public CVE reader'})
    with urllib.request.urlopen(req,timeout=10) as r: raw=r.read(2_000_001)
    if len(raw)>2_000_000: raise ValueError('record too large')
    return parse_record(json.loads(raw),cve)

def bounded_download(url,limit):
    req=urllib.request.Request(url,headers={'User-Agent':'VIGIROK/5 public CVE reader'})
    with urllib.request.urlopen(req,timeout=25) as r:
        raw=r.read(limit+1)
    if len(raw)>limit:raise ValueError('Public response too large')
    return raw

def delta_records(raw,wanted):
    """Read only selected CVE files from the official ZIP; never extract to disk."""
    records={}
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        members=archive.infolist()
        if len(members)>50000:raise ValueError('Too many delta entries')
        for member in members:
            name=member.filename.rsplit('/',1)[-1]
            cve=name[:-5] if name.endswith('.json') else ''
            if cve not in wanted or member.file_size>2_000_000:continue
            if cve in records:raise ValueError('Duplicate CVE in archive')
            try:records[cve]=parse_record(json.loads(archive.read(member)),cve)
            except (ValueError,TypeError,KeyError):continue
    return records

def bulk_delta(wanted,now):
    if not wanted:return {},None
    meta=json.loads(bounded_download('https://api.github.com/repos/CVEProject/cvelistV5/releases/latest',2_000_000))
    assets=[]
    for a in meta.get('assets',[]):
        name=a.get('name','');url=a.get('browser_download_url','');updated=stamp(a.get('updated_at'))
        if not re.fullmatch(r'\d{4}-\d{2}-\d{2}_delta_CVEs_at_\d{4}Z\.zip',name):continue
        if not url.startswith('https://github.com/CVEProject/cvelistV5/releases/download/') or not url.endswith('/'+name):continue
        if not updated or not dt.timedelta(0)<=now-updated<=dt.timedelta(hours=36):continue
        if not 0<a.get('size',0)<=32_000_000:continue
        assets.append((updated,url))
    if not assets:return {},None
    updated,url=max(assets)
    return delta_records(bounded_download(url,32_000_000),wanted),updated

def select_queue(cards,cache,now,budget):
    """Reserve capacity for today's issues; rotate historical KEV, not just lowest IDs."""
    def due(c):
        v=cache.get(c['cve'],{}); t=stamp(v.get('checked'))
        return not t or now-t>=dt.timedelta(hours=24 if v.get('record') else 6)
    def rank(c):
        v=cache.get(c['cve'],{}); t=stamp(c.get('date'))
        return (('P1','P2','NQ','P3').index(c['priority']),bool(v.get('record')),v.get('checked',''),-(c.get('score') or 0),-(c.get('epss') or 0),-t.timestamp() if t else 0,c['cve'])
    # Within each tier, prefer missing records, rotate oldest attempts first.
    recent=sorted((c for c in cards if c['recent'] and due(c)),key=rank)
    historical=sorted((c for c in cards if not c['recent'] and (c['priority']=='P1' or c.get('week')) and due(c)),key=rank)
    reserve=min(len(historical),budget//5)
    selected=recent[:budget-reserve]+historical[:reserve]
    seen={c['cve'] for c in selected}
    selected += [c for c in recent+historical if c['cve'] not in seen][:max(0,budget-len(selected))]
    return selected

def enrich(cards,now,offline=False,budget=300):
    cache=load(CACHE,{})
    cache={k:v for k,v in cache.items() if isinstance(v,dict) and stamp(v.get('checked')) and now-stamp(v['checked'])<dt.timedelta(days=45)}
    candidates=[c for c in cards if c['recent'] or c.get('week') or c['priority']=='P1']
    bulk_count=0;bulk_error=None
    if not offline:
        wanted={c['cve'] for c in candidates if not cache.get(c['cve'],{}).get('record') or (stamp(cache[c['cve']].get('checked')) and now-stamp(cache[c['cve']]['checked'])>=dt.timedelta(hours=24))}
        try:
            records,observed=bulk_delta(wanted,now)
            if observed:
                for cve,record in records.items():
                    old=cache.get(cve,{})
                    if stamp(old.get('success')) and stamp(old['success'])>observed:continue
                    cache[cve]={'record':record,'checked':observed.isoformat(),'success':observed.isoformat()};bulk_count+=1
        except Exception as exc:bulk_error=type(exc).__name__
    queue=select_queue(candidates,cache,now,budget)
    failed=success=0
    if not offline:
        with cf.ThreadPoolExecutor(max_workers=8) as pool:
            fs={pool.submit(fetch_one,c['cve']):c['cve'] for c in queue}
            for f in cf.as_completed(fs):
                k=fs[f]; old=cache.get(k,{})
                try: cache[k]={'checked':now.isoformat(),'record':f.result(),'success':now.isoformat()}; success+=1
                except Exception: cache[k]={**old,'checked':now.isoformat(),'error':True}; failed+=1
        save(CACHE,cache)
    for c in cards:
        v=cache.get(c['cve'],{}); c['record']=v.get('record'); c['record_checked']=v.get('success'); c['record_error']=bool(v.get('error'))
    print(f'Enrichissement CVE : archive différentielle {bulk_count}, requêtes individuelles {success}/{len(queue) if not offline else 0}, erreur archive {bulk_error or "aucune"}')
    return {'bulk_records':bulk_count,'bulk_error':bulk_error,'attempted':0 if offline else len(queue),'success':success,'failed':failed,'budget':budget,'available':sum(bool(c['record']) for c in cards),'pending':sum(not c['record'] for c in candidates),'recent_attempted':0 if offline else sum(c['recent'] for c in queue),'recent_success':0 if offline else sum(c['recent'] and cache.get(c['cve'],{}).get('success')==now.isoformat() for c in queue)}
