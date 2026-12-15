"""Documentary evidence categories; patch links are not verified remediation instructions."""
import re
def has_cpe_version(config):
    if isinstance(config,list):return any(has_cpe_version(x) for x in config)
    if not isinstance(config,dict):return False
    if config.get('negate') is True:return False
    if config.get('vulnerable') is True:
        criteria=str(config.get('criteria',''))
        parts=re.split(r'(?<!\\):',criteria)
        return bool(any(config.get(x) for x in ('versionStartIncluding','versionStartExcluding','versionEndIncluding','versionEndExcluding')) or (len(parts)>5 and parts[0]=='cpe' and parts[5] not in ('','*','-')))
    return any(has_cpe_version(config.get(x,[])) for x in ('nodes','children','cpeMatch'))

def patch_refs(card):
    refs=[]
    for source,items in (('NVD',card.get('nvd_refs',[])),('CNA',(card.get('record') or {}).get('references',[]))):
        for r in items:
            if isinstance(r,dict) and str(r.get('url','')).startswith('https://') and any(str(t).lower()=='patch' for t in r.get('tags',[])):
                refs.append({'source':source,'url':r['url']})
    return list({(x['source'],x['url']):x for x in refs}.values())
