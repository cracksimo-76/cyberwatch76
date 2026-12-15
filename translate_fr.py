#!/usr/bin/env python3
"""Translate public alerts locally; never replace the source text."""
import hashlib, json, os, re, time
from pathlib import Path
ROOT = Path(__file__).resolve().parent
DATA = ROOT / 'site' / 'data.json'
CACHE = ROOT / '.cache' / 'translations-fr.json'
FIELDS = ('title', 'description', 'action')
RANK = {'Exploitation avérée':0, 'Alerte CERT-FR':1, 'Critique':2, 'Élevée':3, 'Modérée / faible':4, 'Non évaluée':5}
CVE = re.compile(r'\bCVE-\d{4}-\d{4,}\b', re.I)

def key(s): return hashlib.sha256(('en-fr-v1\0'+s).encode()).hexdigest()
def save(path, obj):
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix('.tmp')
    tmp.write_text(json.dumps(obj, ensure_ascii=False, separators=(',',':')), encoding='utf-8')
    os.replace(tmp, path)
def glossary(original,translated):
    # Context-specific, conservative correction; keep original text visible.
    if re.search(r'\b(network|ethernet|switch port|switches|cisco|switch firmware)\b',original,re.I) and re.search(r'\bswitch(?:es)?\b',original,re.I):
        translated=re.sub(r'\binterrupteurs\b','commutateurs',translated,flags=re.I)
        translated=re.sub(r'\binterrupteur\b','commutateur',translated,flags=re.I)
    return translated

# Common public software names. This is a linguistic glossary, not an inventory.
PRODUCT = re.compile(r'(?<![\w-])(?:Puppet Enterprise|Puppet Server|puppet-agent|Perforce|Vite|Vitejs|JavaScript|TypeScript|Node\.js|React|Vue\.js|Nuxt|Kubernetes|Docker|Linux|OpenSSL|OpenSSH|PostgreSQL|Redis|WordPress|GitHub|GitLab|Python|Rust|Firefox|Chromium|Android)(?![\w-])')
def translation_valid(original, translated):
    if not isinstance(translated,str) or not translated.strip(): return False
    if set(CVE.findall(original.upper())) != set(CVE.findall(translated.upper())): return False
    versions=re.compile(r'\b\d+(?:\.\d+){1,4}\b')
    if sorted(versions.findall(original))!=sorted(versions.findall(translated)):return False
    if any(x not in translated for x in re.findall(r'\bBOD\s+\d{2}-\d{2}\b',original)):return False
    return set(PRODUCT.findall(original)).issubset(set(PRODUCT.findall(translated)))

def translate_safe(original, translator):
    # Mask proper names when possible; if markers are altered, retry unmasked.
    names=[]
    def mask(m):
        names.append(m.group())
        return ' VIGIROKPROTECTED%04dTOKEN ' % (len(names)-1)
    if 'VIGIROKPROTECTED' not in original:
        masked=PRODUCT.sub(mask,original)
        if names:
            translated=translator(masked).strip()
            for i,name in enumerate(names):
                translated=translated.replace('VIGIROKPROTECTED%04dTOKEN' % i,name)
            translated=glossary(original,translated)
            if 'VIGIROKPROTECTED' not in translated and translation_valid(original,translated): return translated
    translated=glossary(original,translator(original).strip())
    return translated if translation_valid(original,translated) else ''

def run():
    data = json.loads(DATA.read_text(encoding='utf-8'))
    try: cache = json.loads(CACHE.read_text(encoding='utf-8'))
    except (OSError, ValueError): cache = {}
    rows = [r for r in data['items'] if r['source'] != 'CERT-FR']
    rows.sort(key=lambda r: r.get('date',''), reverse=True)
    rows.sort(key=lambda r: RANK.get(r.get('priority'), 6))
    # Prioritize critical or exploited records even outside seven days; then backfill older noncritical records.
    import datetime as dt
    cutoff = (dt.datetime.now(dt.timezone.utc)-dt.timedelta(days=7)).isoformat()
    rows.sort(key=lambda r: (r.get('date','') < cutoff))
    originals = {key(r[f]):r[f] for r in rows for f in FIELDS if r.get(f)}
    cache = {k:glossary(originals[k],v) for k,v in cache.items() if k in originals and translation_valid(originals[k],v)}
    pending = [r for r in rows if any(r.get(f) and key(r[f]) not in cache for f in FIELDS)]
    error = None
    if pending:
        try:
            import argostranslate.package as pkg
            import argostranslate.translate as tr
            if not any(p.from_code=='en' and p.to_code=='fr' for p in pkg.get_installed_packages()):
                pkg.update_package_index()
                p = next(p for p in pkg.get_available_packages() if p.from_code=='en' and p.to_code=='fr')
                pkg.install_from_path(p.download())
            deadline = time.monotonic()+150
            for row in pending[:120]:
                if time.monotonic() >= deadline: break
                for f in FIELDS:
                    s=row.get(f,'')
                    if not s or key(s) in cache: continue
                    if time.monotonic() >= deadline: break
                    # Preserve original and skip suspect CVE transformations.
                    t=translate_safe(s,lambda text:tr.translate(text,'en','fr'))
                    if t:
                        cache[key(s)]=t
                if time.monotonic() >= deadline: break
        except Exception as exc:
            error=type(exc).__name__
            print('Traduction partielle ou indisponible :', error, flush=True)
    for r in rows:
        for f in FIELDS:
            if r.get(f) and key(r[f]) in cache: r[f+'_fr']=cache[key(r[f])]
            else: r.pop(f+'_fr',None)
    complete=sum(all(not r.get(f) or r.get(f+'_fr') for f in FIELDS) for r in rows)
    data['translation_fr']={'complete':complete,'total':len(rows),'error':error}
    save(CACHE,cache)
    save(DATA,data)
    print(f'Traductions complètes : {complete}/{len(rows)}')
if __name__ == '__main__': run()
