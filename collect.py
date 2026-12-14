#!/usr/bin/env python3
"""VIGIROK — collecte des bulletins publics."""
import concurrent.futures, datetime as dt, email.utils, html, http.server, json, os, re, threading, time, urllib.parse, urllib.request, webbrowser, xml.etree.ElementTree as ET
from pathlib import Path
ROOT = Path(__file__).resolve().parent
CACHE = ROOT / '.cache' / 'veille_cache.json'
UTC = dt.timezone.utc
CVE = re.compile(r'\bCVE-\d{4}-\d{4,}\b', re.I)
SOURCES = {
 'CERT-FR': ('rss', 'https://cert.cyber.gouv.fr/feed/'),
 'CERT-EU': ('rss', 'https://cert.europa.eu/publications/security-advisories-rss'),
 'CISA – KEV': ('kev', 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json'),
 'Microsoft – MSRC': ('rss', 'https://api.msrc.microsoft.com/update-guide/rss'),
 'NIST – NVD': ('nvd', 'https://services.nvd.nist.gov/rest/json/cves/2.0'),
 'Cisco PSIRT': ('rss', 'https://sec.cloudapps.cisco.com/security/center/psirtrss20/CiscoSecurityAdvisory.xml'),
 'Fortinet PSIRT': ('rss', 'https://fortiguard.fortinet.com/rss/ir.xml'),
 'Debian Security': ('rss', 'https://www.debian.org/security/dsa-long'),
 'Ubuntu Security': ('rss', 'https://ubuntu.com/security/notices/rss.xml'),
 'Red Hat Security': ('rss', 'https://security.access.redhat.com/data/meta/v1/rhsa.rss'),
 'Gentoo Security': ('rss', 'https://security.gentoo.org/glsa/feed.rss'),
}
TECH = {
 'Microsoft / Windows': r'microsoft|windows|exchange|active directory|outlook|sharepoint|office 365|m365|\bentra\b|\b\.net\b|azure',
 'Citrix / NetScaler': r'citrix|netscaler', 'VMware': r'vmware|vsphere|esxi|vcenter',
 'Réseau / sécurité': r'fortinet|fortigate|fortios|cisco|palo alto|juniper|sonicwall|sophos|checkpoint|check point',
 'Apple': r'apple|ipados|\bios\b|macos|iphone|ipad|webkit',
 'Android / Samsung': r'android|samsung|galaxy',
 'Web / CMS': r'wordpress|\bphp\b|apache|nginx|drupal|joomla',
 'Navigateurs': r'chrome|chromium|firefox|edge browser|safari|microsoft edge',
 'Linux': r'linux|ubuntu|debian|red hat|rhel|suse',
 'Bases de données': r'postgresql|mysql|mariadb|mongodb|redis|oracle database|sql server',
 'Outils de développement': r'gitlab|github|jenkins|kubernetes|docker|node\.js|python|golang',
 'Applications et services': r'erp|crm|messagerie|email gateway|video management|content management',
}
LOCK = threading.RLock()
STATE = {'items': [], 'sources': {}, 'last_run': None, 'busy': False}

def now(): return dt.datetime.now(UTC)
def date(s):
 if not s: return ''
 try:
  d=dt.datetime.fromisoformat(s.replace('Z','+00:00'))
 except ValueError:
  try: d=email.utils.parsedate_to_datetime(s)
  except (ValueError,TypeError): return ''
 if not d: return ''
 return (d if d.tzinfo else d.replace(tzinfo=UTC)).astimezone(UTC).isoformat()
def plain(s): return re.sub(r'\s+', ' ', html.unescape(re.sub(r'<[^>]*>', ' ', s or ''))).strip()
def safeurl(s): return s if urllib.parse.urlparse(s).scheme in ('https','http') and urllib.parse.urlparse(s).netloc else ''
def fetch(url):
 req=urllib.request.Request(url,headers={'User-Agent':'VIGIROK/1.0 (security bulletin reader)','Accept':'application/json, application/rss+xml, application/atom+xml, application/xml, text/xml, */*'})
 with urllib.request.urlopen(req,timeout=22) as r:
  data=r.read(30_000_001)
  if len(data)>30_000_000: raise ValueError('Réponse trop volumineuse')
  return data

def item(source,title,desc,link,published,kind='Avis',cves=None,score=None,exploited=False,action='',ransomware='',key=None):
 title=plain(title); desc=plain(desc); link=safeurl(link)
 cv=sorted(set(x.upper() for x in (cves or [])+CVE.findall(title+' '+desc+' '+link)))
 return dict(id=source+'|'+(key or link or title),source=source,title=title,description=desc[:6000],url=link,date=date(published),kind=kind,cves=cv,score=score,exploited=exploited,action=plain(action),ransomware=ransomware)

def rss(source,data):
 root=ET.fromstring(data)
 def tag(x): return x.tag.split('}')[-1]
 def field(n,*names):
  for name in names:
   for e in n:
    if tag(e)==name:
     v=''.join(e.itertext()).strip()
     if v: return v
  return ''
 out=[]
 for n in root.iter():
  if tag(n) not in ('item','entry'): continue
  title=field(n,'title'); link=field(n,'link')
  if not link:
   link=next((x.get('href','') for x in n if tag(x)=='link' and x.get('rel','alternate')=='alternate'),'')
  if not title or not safeurl(link): continue
  desc=field(n,'description','summary','encoded','content')
  kind='Alerte CERT-FR' if source=='CERT-FR' and '/alerte/' in link else ('Avis CERT-FR' if source=='CERT-FR' and '/avis/' in link else 'Publication')
  row=item(source,title,desc,link,field(n,'updated','pubDate','published','date'),kind); row['published']=date(field(n,'published','pubDate','date')); out.append(row)
 if tag(root) not in ('rss','feed','RDF'): raise ValueError('Format RSS/Atom inattendu')
 return out

def kev(data):
 rows=json.loads(data)['vulnerabilities']; out=[]
 for v in rows:
  c=v['cveID']; out.append(item('CISA – KEV', v['vendorProject']+' '+v['product']+' — '+v['vulnerabilityName'],v['shortDescription'],'https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext='+urllib.parse.quote(c),v['dateAdded'],'Ajout au catalogue KEV',[c],exploited=True,action=v.get('requiredAction',''),ransomware=v.get('knownRansomwareCampaignUse',''),key=c))
 return out

def nvd(data):
 obj=json.loads(data); out=[]
 for wrap in obj['vulnerabilities']:
  v=wrap['cve']; c=v['id']; desc=next((x['value'] for x in v.get('descriptions',[]) if x['lang']=='en'),'')
  score=None
  for version in ('cvssMetricV40','cvssMetricV31','cvssMetricV30','cvssMetricV2'):
   vals=v.get('metrics',{}).get(version,[])
   if vals:
    m=next((x for x in vals if x.get('type')=='Primary'),vals[0]); score=m.get('cvssData',{}).get('baseScore'); break
  if v.get('vulnStatus')=='Rejected': continue
  row=item('NIST – NVD',c+' — '+(desc[:150]+'…' if len(desc)>150 else desc),desc,'https://nvd.nist.gov/vuln/detail/'+c,v.get('lastModified') or v['published'],'Fiche CVE (mise à jour NVD)',[c],score,bool(v.get('cisaExploitAdd')),v.get('cisaRequiredAction',''),key=c); row['published']=date(v['published'])
  row['cvss_metrics']=[{'version':str(m.get('cvssData',{}).get('version') or version),'source':str(m.get('source') or ''),'type':str(m.get('type') or ''),'score':m.get('cvssData',{}).get('baseScore'),'vector':m.get('cvssData',{}).get('vectorString','')} for version in ('cvssMetricV40','cvssMetricV31','cvssMetricV30','cvssMetricV2') for m in v.get('metrics',{}).get(version,[]) if m.get('cvssData',{}).get('baseScore') is not None]
  row['nvd_configurations']=v.get('configurations',[])
  out.append(row)
 return out,obj.get('totalResults',len(out))

def collect(source,kind,url):
 warning=''
 if kind=='rss':
  rows=rss(source,fetch(url))
  if rows and any(not r['date'] for r in rows): warning='Certaines publications ne comportent pas de date exploitable.'
 elif kind=='kev':
  try: raw=fetch(url)
  except Exception:
   raw=fetch('https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json')
  rows=kev(raw)
 else:
  end=now(); start=end-dt.timedelta(days=3)
  fmt=lambda d:d.isoformat(timespec='milliseconds')
  q=urllib.parse.urlencode(dict(lastModStartDate=fmt(start),lastModEndDate=fmt(end),resultsPerPage=2000))
  rows,total=nvd(fetch(url+'?'+q))
  for offset in range(2000,min(total,6000),2000):
   time.sleep(6.5); extra,_=nvd(fetch(url+'?'+q+'&startIndex='+str(offset))); rows.extend(extra)
  if total>6000: warning=f'Collecte NVD partielle : {total} résultats, plafond de 6000.'
 return rows,warning

def load():
 try:
  obj=json.loads(CACHE.read_text(encoding='utf-8')); STATE.update({k:obj[k] for k in ('items','sources','last_run') if k in obj})
 except (OSError,ValueError,TypeError): pass

def refresh():
 with LOCK:
  if STATE['busy']: return False
  STATE['busy']=True
 threading.Thread(target=run_refresh,daemon=True).start(); return True

def run_refresh():
 try:
  with concurrent.futures.ThreadPoolExecutor(max_workers=5) as pool:
   futures={pool.submit(collect,name,*spec):name for name,spec in SOURCES.items()}
   for f in concurrent.futures.as_completed(futures):
    name=futures[f]
    try:
     rows,warning=f.result()
     with LOCK:
      merged={x['id']:x for x in STATE['items']}; merged.update({x['id']:x for x in rows})
      STATE['items']=list(merged.values()); STATE['sources'][name]={'ok':True,'time':now().isoformat(),'count':len(rows),'warning':warning}
    except Exception as e:
     with LOCK:
      old=STATE['sources'].get(name,{}); STATE['sources'][name]={'ok':False,'time':old.get('time'),'error':str(e)[:250]}
  with LOCK:
   cutoff=(now()-dt.timedelta(days=30)).isoformat()
   STATE['items']=[x for x in STATE['items'] if x['source']=='CISA – KEV' or not x['date'] or x['date']>=cutoff]
   STATE['last_run']=now().isoformat(); CACHE.parent.mkdir(parents=True,exist_ok=True); tmp=CACHE.with_suffix('.tmp'); tmp.write_text(json.dumps({k:v for k,v in STATE.items() if k!='busy'},ensure_ascii=False),encoding='utf-8'); os.replace(tmp,CACHE)
 except Exception as e:
  raise RuntimeError('Erreur de sauvegarde ou de collecte') from e
 finally:
  with LOCK: STATE['busy']=False

def snapshot():
 with LOCK:
  items=[dict(x) for x in STATE['items']]; meta={k:v for k,v in STATE.items() if k!='items'}
 kev_cves={c for x in items if x['source']=='CISA – KEV' for c in x['cves']}
 scores={}
 for x in items:
  if x['source']=='NIST – NVD' and x['score'] is not None and len(x['cves'])==1:
   for c in x['cves']: scores[c]=x['score']
 for x in items:
  x['exploited']=bool(len(x['cves'])==1 and x['cves'][0] in kev_cves)
  score=x['score']
  if score is None and len(x['cves'])==1: score=scores.get(x['cves'][0])
  x['score']=score
  x['priority']='Exploitation avérée' if x['exploited'] else ('Alerte CERT-FR' if x['kind']=='Alerte CERT-FR' else ('Critique' if score is not None and score>=9 else ('Élevée' if score is not None and score>=7 else ('Modérée / faible' if score is not None else 'Non évaluée'))))
  x['tech']=[k for k,p in TECH.items() if re.search(p,x['title']+' '+x['description'],re.I)]
 return dict(meta,items=items,technologies=list(TECH),configured=list(SOURCES))


if __name__ == '__main__':
 load()
 run_refresh()
 payload=snapshot()
 payload['busy']=False
 for status in payload['sources'].values():
  if 'error' in status: status['error']='Collecte indisponible (voir journal GitHub Actions).'
 target=ROOT/'site'/'data.json'
 tmp=target.with_suffix('.tmp'); tmp.write_text(json.dumps(payload,ensure_ascii=False,separators=(',',':')),encoding='utf-8'); os.replace(tmp,target)
 print('Publications :',len(payload['items']))
 for name,status in STATE['sources'].items(): print(name, status)
