"""Optional public-only ntfy alerts. Pure queue logic, explicit production activation."""
import os,re,hashlib,urllib.request,datetime as dt
from pathlib import Path
from anticipation import load,save,stamp,UTC,CVE
ROOT=Path(__file__).resolve().parent
CACHE=ROOT/'.cache'/'v5-memory.json'
MAX_BATCH=25

def build_queue(d,s,now):
    sent={k:v for k,v in s.get('notified',{}).items() if stamp(v) and dt.timedelta(0)<=now-stamp(v)<dt.timedelta(days=90)}
    pending={k:v for k,v in s.get('pending_alerts',{}).items() if k not in sent and isinstance(v,dict) and stamp(v.get('time')) and dt.timedelta(0)<=now-stamp(v['time'])<=dt.timedelta(hours=24)}
    generated=stamp(d.get('generated'))
    if not generated or s.get('last_run')!=d.get('generated') or not dt.timedelta(0)<=now-generated<=dt.timedelta(hours=3) or not d.get('audit',{}).get('baseline') or not d.get('audit',{}).get('good'):
        return sent,pending,[]
    good=set(s.get('good',[]))
    def add(key,label,rank):
        if key not in sent and key not in pending:pending[key]={'time':now.isoformat(),'label':label,'rank':rank}
    for c in d.get('cards',[]):
        cve=c.get('cve','')
        if not CVE.fullmatch(cve):continue
        if c.get('recent') and c.get('first_seen')==d['generated'] and not c.get('kev') and isinstance(c.get('score'),(int,float)) and c['score']>=7 and 'NIST – NVD' in good:
            critical=c['score']>=9
            add(cve+(':CRITIQUE' if critical else ':ELEVE'),cve+' · CVSS '+('critique' if critical else 'élevé')+', première observation',2 if critical else 4)
    for e in d.get('new_events',[]):
        cve=e.get('cve',''); changes=e.get('changes',[])
        if not CVE.fullmatch(cve) or e.get('priority') not in ('P1','P2') or not changes:continue
        kev=any('inscription au catalogue KEV' in change for change in changes)
        if kev and 'CISA – KEV' in good:
            add(cve+':KEV',cve+' · nouvelle inscription KEV observée',0)
        elif not kev:
            key=cve+':'+hashlib.sha256('|'.join(changes).encode()).hexdigest()[:16]
            add(key,cve+' · changement documenté observé',3)
    for r in d.get('new_cert',[]):
        key=r.get('id','')
        if 'CERT-FR' in good and re.fullmatch(r'CERTFR-\d{4}-(?:ALE|AVI)-\d+',key):
            add(key,key+' · nouveau bulletin CERT-FR observé',1 if r.get('kind')=='Alerte CERT-FR' else 5)
    batch=sorted(pending.items(),key=lambda x:(x[1]['rank'],x[1]['time'],x[0]))[:MAX_BATCH]
    return sent,pending,batch

def run():
    topic=os.environ.get('NTFY_TOPIC','');token=os.environ.get('NTFY_TOKEN','')
    if not topic or not token:print('Notifications désactivées (secrets absents).');return
    if not re.fullmatch(r'[A-Za-z0-9_-]{20,128}',topic):raise ValueError('Topic invalide : identifiant aléatoire long requis')
    d=load(ROOT/'.center-full.json',{});s=load(CACHE,{});now=dt.datetime.now(UTC)
    seen,pending,batch=build_queue(d,s,now)
    # Save the queue before attempting delivery. Failure leaves pending alerts for a later cycle.
    s['notified']=seen;s['pending_alerts']=pending;save(CACHE,s)
    if not batch:return
    body='\n'.join(v['label'] for _,v in batch)+f'\n{len(batch)} alertes publiques. Vérifier les sources.'
    req=urllib.request.Request('https://ntfy.sh/'+topic,data=body.encode(),headers={'Authorization':'Bearer '+token,'Title':'VIGIROK - veille publique','Priority':'4','Content-Type':'text/plain; charset=utf-8'},method='POST')
    try:
        with urllib.request.urlopen(req,timeout=15) as r:
            if r.status not in (200,201):raise RuntimeError('notification non confirmée')
    except Exception:print('Échec notification (aucun secret affiché)');return
    for k,_ in batch:
        seen[k]=now.isoformat();pending.pop(k,None)
    s['notified']=seen;s['pending_alerts']=pending;save(CACHE,s)
    print('Notifications envoyées :',len(batch),'en attente :',len(pending))
if __name__=='__main__':run()
