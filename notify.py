"""Optional ntfy notifications. No recipient data in the repository or published files."""
import os,json,re,urllib.request,datetime as dt
from pathlib import Path
from anticipation import load,save,stamp,UTC
ROOT=Path(__file__).resolve().parent; CACHE=ROOT/'.cache'/'v5-memory.json'
def run():
    topic=os.environ.get('NTFY_TOPIC',''); token=os.environ.get('NTFY_TOKEN','')
    if not topic or not token: print('Notifications désactivées (secrets absents).'); return
    if not re.fullmatch(r'[A-Za-z0-9_-]{20,128}',topic): raise ValueError('Topic invalide : utiliser un identifiant aléatoire long')
    d=load(ROOT/'.center-full.json',{}); s=load(CACHE,{}); now=dt.datetime.now(UTC); sent=s.get('notified',{}); seen={k:v for k,v in sent.items() if stamp(v) and now-stamp(v)<dt.timedelta(days=90)}
    if not s.get('last_run') or not d.get('audit',{}).get('baseline') or d.get('audit',{}).get('good',0)==0: return
    good=set(s.get('good',[]))
    alerts={}
    for c in d['cards']:
        if c['recent'] and c.get('first_seen')==d.get('generated') and not c['kev'] and c['score'] is not None and c['score']>=9 and 'NIST – NVD' in good:
            key=c['cve']+':CRITIQUE'
            if key not in seen: alerts[key]=c['cve']+' · CVSS critique, première observation'
    for e in d['new_events']:
        if e['priority'] in ('P1','P2') and e.get('changes'):
            import hashlib
            key=e['cve']+':'+hashlib.sha256('|'.join(e['changes']).encode()).hexdigest()[:16]
            if key not in seen: alerts[key]=e['cve']+' · changement observé'
    if not alerts: return
    batch=list(alerts.items())[:25]; body='\n'.join(v for _,v in batch)+f'\n{len(batch)} alertes publiques. Vérifier les sources.'
    req=urllib.request.Request('https://ntfy.sh/'+topic,data=body.encode(),headers={'Authorization':'Bearer '+token,'Title':'VIGIROK - veille publique','Priority':'4','Content-Type':'text/plain; charset=utf-8'},method='POST')
    try:
        with urllib.request.urlopen(req,timeout=15) as r:
            if r.status not in (200,201): raise RuntimeError('notification non confirmée')
    except Exception: print('Échec notification (aucun secret affiché)'); return
    seen.update({k:now.isoformat() for k,_ in batch}); s['notified']=seen; save(CACHE,s); print('Notifications envoyées :',len(batch))
if __name__=='__main__':run()
