"""Persist only allowlisted public observation files; test the same Git procedure locally."""
import json, os, subprocess, sys, tempfile
from pathlib import Path

FILES=('v5-memory.json','anticipation-v1.json')
BRANCH='vigirok-memory'

def git(*args,cwd,check=True):
    return subprocess.run(['git',*args],cwd=cwd,check=check,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)

def validate(directory):
    for name in FILES:
        path=directory/name
        if not path.is_file() or path.stat().st_size>30_000_000: raise ValueError('Invalid public memory size: '+name)
        obj=json.loads(path.read_text(encoding='utf-8'))
        required={'last_run','good','history_schema','kev_catalog'}|({'records','events','snapshots'} if name==FILES[0] else {'cves','history','epss'})
        if not isinstance(obj,dict) or not required.issubset(obj): raise ValueError('Invalid public memory format: '+name)
    return {name:(directory/name).read_bytes() for name in FILES}

def persist(directory,cwd):
    content=validate(directory)
    g=lambda *a,**k:git(*a,cwd=cwd,**k)
    g('config','user.name','vigirok-bot')
    g('config','user.email','41898282+github-actions[bot]@users.noreply.github.com')
    exists=g('ls-remote','--exit-code','origin','refs/heads/'+BRANCH,check=False)
    if exists.returncode==0:
        g('fetch','--depth=1','origin',BRANCH)
        g('switch','-C',BRANCH,'FETCH_HEAD')
    elif exists.returncode==2:
        g('switch','--orphan',BRANCH)
    else:
        raise RuntimeError('Cannot read public memory branch')
    for name,data in content.items(): (cwd/name).write_bytes(data)
    g('add','--',*FILES)
    tracked=set(g('ls-files').stdout.splitlines())
    if tracked!=set(FILES): raise RuntimeError('Unexpected files on public memory branch')
    diff=g('diff','--cached','--quiet',check=False)
    if diff.returncode==1:
        g('commit','-m','Update public cyber observation history')
        g('push','origin','HEAD:refs/heads/'+BRANCH)
    elif diff.returncode!=0: raise RuntimeError('Cannot compare public memory')
    tracked=set(g('ls-files').stdout.splitlines())
    if tracked!=set(FILES): raise RuntimeError('Unexpected files on public memory branch')
    print('Public memory persisted: two allowlisted files.')

def self_test():
    with tempfile.TemporaryDirectory() as tmp:
        base=Path(tmp); remote=base/'remote.git'; work=base/'work'; state=base/'state'
        for p in (remote,work,state):p.mkdir()
        git('init','--bare',cwd=remote);git('init','-b','main',cwd=work)
        git('config','user.name','Test',cwd=work);git('config','user.email','test@example.invalid',cwd=work)
        (work/'sentinel').write_text('production unchanged')
        git('add','sentinel',cwd=work);git('commit','-m','main',cwd=work)
        git('remote','add','origin',str(remote),cwd=work);git('push','origin','main',cwd=work)
        main=git('rev-parse','main',cwd=work).stdout.strip()
        for i in range(2):
            common={'last_run':f'2026-01-01T0{i}:00:00+00:00','good':[],'history_schema':2,'kev_catalog':{}}
            for name,obj in zip(FILES,({**common,'records':{},'events':[],'snapshots':[]},{**common,'cves':{},'history':[],'epss':{}})):
                (state/name).write_text(json.dumps(obj))
            persist(state,work)
            assert git('show','HEAD:'+FILES[0],cwd=work).stdout== (state/FILES[0]).read_text()
            git('switch','main',cwd=work)
            assert git('rev-parse','HEAD',cwd=work).stdout.strip()==main
            assert (work/'sentinel').read_text()=='production unchanged'
        assert git('rev-list','--count',BRANCH,cwd=work).stdout.strip()=='2'
        print('Git memory self-test: creation, update, round-trip and main isolation OK.')

if __name__=='__main__':
    if sys.argv[1:] == ['--self-test']:self_test()
    elif len(sys.argv)==2:persist(Path(sys.argv[1]).resolve(),Path.cwd())
    else:raise SystemExit('Usage: persist_memory.py <state directory> | --self-test')
