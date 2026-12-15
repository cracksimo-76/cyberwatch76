"""Translate public CVE detail text locally, preserving original evidence and versions."""
import copy, re, time
from pathlib import Path
from anticipation import load, save
from translate_fr import key, translate_safe, translation_valid

CACHE=Path(__file__).resolve().parent/'.cache'/'detail-translations-v1.json'
# Preserve technical identifiers and version strings, including hyphenated directives.
TECH=re.compile(r'\b(?:BOD\s+\d{2}-\d{2}|[A-Za-z][A-Za-z0-9_-]*\s+\d+(?:\.\d+){1,4}|\d+(?:\.\d+){1,4})\b',re.I)
VERSION=re.compile(r'\b\d+(?:\.\d+){1,4}\b')

def valid(source,translated):
    return translation_valid(source,translated) and sorted(VERSION.findall(source))==sorted(VERSION.findall(translated)) and all(x in translated for x in re.findall(r'\bBOD\s+\d{2}-\d{2}\b',source))

def apply(cards,offline=False,budget=100,seconds=90,translator=None):
    cache=load(CACHE,{})
    cache={k:v for k,v in cache.items() if isinstance(v,str)}
    pending=[];refs=[]; total=0; done=0
    def add(source,target,field,rank):
        nonlocal total
        if not source:return
        total+=1;refs.append((source,target,field,rank))
        if not valid(source,cache.get(key(source),'')):pending.append((rank,source))
    for c in cards:
        rank=(not c.get('recent'),{'P1':0,'P2':1,'NQ':2,'P3':3}.get(c.get('priority'),4))
        r=c.get('record')
        if r:
            # Never mutate the source record retained in the enrichment cache or hashed for history.
            c['record']=r=copy.deepcopy(r)
            for field in ('solutions','workarounds'):
                for x in r.get(field,[]):
                    if x.get('lang','').lower().startswith('en'):
                        add(x.get('value',''),x,'value_fr',(*rank,0))
        if not c.get('translated') and c.get('original'):
            add(c['original'],c,'description_fr',(*rank,1))
        if c.get('action_original'):
            add(c['action_original'],c,'action_fr',(*rank,0))
    error=None
    if pending and not offline:
        try:
            if translator is None:
                import argostranslate.translate as tr
                translator=lambda s:tr.translate(s,'en','fr')
            deadline=time.monotonic()+seconds
            seen=set()
            for rank,source in sorted(pending):
                if len(seen)>=budget or time.monotonic()>=deadline:break
                k=key(source)
                if k in seen:continue
                seen.add(k)
                result=translate_safe(source,translator)
                if valid(source,result):cache[k]=result
        except Exception as exc:
            error=type(exc).__name__
    for source,target,field,_ in refs:
        t=cache.get(key(source),'')
        if valid(source,t):
            target[field]=t;done+=1
    # Prefer verified new translations; otherwise explicitly keep original visible.
    for c in cards:
        if c.get('description_fr'):
            c['description']=c['description_fr'];c['translated']=True
        if c.get('action_fr'):c['action']=c['action_fr']
        elif c.get('action_original') and not valid(c['action_original'],c.get('action','')):c['action']=c['action_original']
    if not offline:save(CACHE,cache)
    print(f'Traduction des fiches : {done}/{total} champs anglais traduits ; erreur : {error or "aucune"}')
    return {'translated':done,'total':total,'error':error}
