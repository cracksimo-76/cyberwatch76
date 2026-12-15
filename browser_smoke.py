"""Real browser checks against local generated public content, no external browser calls."""
import functools, http.server, json, os, shutil, socket, subprocess, threading, time, urllib.request, urllib.error
from pathlib import Path

SITE=Path(__file__).resolve().parent/'site'

def wait(fn,seconds=25):
    deadline=time.monotonic()+seconds
    while time.monotonic()<deadline:
        try:
            if value:=fn():return value
        except (OSError,ValueError,RuntimeError):pass
        time.sleep(.25)
    raise RuntimeError('Browser check timed out')

class Quiet(http.server.SimpleHTTPRequestHandler):
    def log_message(self,*args):pass

def run():
    driver=shutil.which('chromedriver') or str(Path(os.environ.get('CHROMEWEBDRIVER','/not-installed'))/'chromedriver')
    if not Path(driver).is_file():raise RuntimeError('ChromeDriver not installed')
    server=http.server.ThreadingHTTPServer(('127.0.0.1',0),functools.partial(Quiet,directory=str(SITE)))
    threading.Thread(target=server.serve_forever,daemon=True).start()
    with socket.socket() as sock:
        sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
    proc=subprocess.Popen([driver,'--port='+str(port)],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    origin=f'http://127.0.0.1:{port}'; base=f'http://127.0.0.1:{server.server_port}'
    def call(path,body=None,method=None):
        req=urllib.request.Request(origin+path,data=None if body is None else json.dumps(body).encode(),headers={'Content-Type':'application/json'},method=method)
        try:
            with urllib.request.urlopen(req,timeout=40) as res:return json.load(res).get('value')
        except urllib.error.HTTPError as exc:
            try:message=json.loads(exc.read()).get('value',{}).get('message','')
            except Exception:message=''
            raise RuntimeError(f'ChromeDriver {path}: HTTP {exc.code} {message[:500]}') from exc
    sid=None
    try:
        wait(lambda:call('/status').get('ready'))
        capabilities={'browserName':'chrome','goog:chromeOptions':{'args':['--headless=new','--no-sandbox','--disable-dev-shm-usage','--disable-background-networking','--no-proxy-server','--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE localhost, EXCLUDE 127.0.0.1','--window-size=1280,900']}}
        session=call('/session',{'capabilities':{'alwaysMatch':capabilities}})
        sid=session['sessionId']; path='/session/'+sid
        def js(script,*args):return call(path+'/execute/sync',{'script':script,'args':list(args)})
        def cdp(cmd,params):return call(path+'/goog/cdp/execute',{'cmd':cmd,'params':params})
        # Confirm the local HTTP server is ready; block external HTTPS fetches in the page.
        with urllib.request.urlopen(base+'/center.html',timeout=5) as res:assert res.status==200
        cdp('Network.enable',{})
        cdp('Network.setBlockedURLs',{'urls':['https://*']})
        call(path+'/url',{'url':base+'/center.html'})
        wait(lambda:js("return document.querySelectorAll('#kpis .kpi').length===4"))
        assert js("return document.querySelector('#status').textContent.includes('Collecte')")
        js("document.querySelector('#quick-all').click()")
        assert js("return !document.querySelector('#cves').hidden && document.querySelector('#situation').hidden")
        # Select a known CVE from the generated index and check its lazy-loaded detail.
        data=json.loads((SITE/'center.json').read_text())
        assert data['cards'],'empty CVE index'
        c=next((x for x in data['cards'] if x['recent']),data['cards'][0])
        js("let p=document.querySelector('#period');p.value='all';p.dispatchEvent(new Event('change'));let q=document.querySelector('#q');q.value=arguments[0];q.dispatchEvent(new Event('input'))",c['cve'])
        wait(lambda:js("return document.querySelector('#cards article')?.textContent.includes(arguments[0])",c['cve']))
        js("document.querySelector('#cards article summary').click()")
        wait(lambda:js("return document.querySelector('#detail-pane').textContent.includes('Fiche CVE officielle')"))
        cdp('Emulation.setDeviceMetricsOverride',{'width':390,'height':844,'deviceScaleFactor':2,'mobile':True})
        wait(lambda:js("return innerWidth<=400"))
        assert js("return document.documentElement.scrollWidth<=innerWidth+3"),'Mobile horizontal overflow'
        js("document.querySelector('#cards article summary').click();document.querySelector('#cards article summary').click()")
        wait(lambda:js("return document.querySelector('#cards article').textContent.includes('Fiche CVE officielle')"))
        js("document.querySelector('#reset').click()")
        assert js("return document.querySelector('#q').value==='' && document.querySelector('#evidence').value===''")
        js("location.hash='audit'")
        wait(lambda:js("return !document.querySelector('#audit').hidden && document.querySelector('#cves').hidden"))
        js("location.hash='cves'")
        wait(lambda:js("return !document.querySelector('#cves').hidden"))
        # Verify that a local-only preference survives a reload.
        if js("return !!document.querySelector('#favorites input')"):
            js("document.querySelector('#favorites input').click()")
            saved=js("return localStorage.getItem('vigirok5-favorites')")
            assert saved
            call(path+'/refresh',{})
            wait(lambda:js("return document.querySelectorAll('#kpis .kpi').length===4"))
            assert js("return localStorage.getItem('vigirok5-favorites')")==saved
        # Radar navigation, quality panel, direct CVE link and responsive layout.
        call(path+'/url',{'url':base+'/anticipation.html'})
        wait(lambda:js("return document.querySelector('.radar-nav a[aria-current]')?.hash==='#overview'"))
        js("location.hash='quality'")
        wait(lambda:js("return !document.querySelector('#quality').hidden && document.querySelector('#overview').hidden"))
        assert js("return document.querySelectorAll('#quality progress').length>=4")
        assert js("return document.documentElement.scrollWidth<=innerWidth+3"),'Radar mobile horizontal overflow'
        cdp('Emulation.clearDeviceMetricsOverride',{})
        js("location.hash='radar'")
        wait(lambda:js("return !document.querySelector('#radar').hidden && document.querySelector('#quality').hidden"))
        call(path+'/url',{'url':base+'/center.html?cve='+c['cve']+'#cves'})
        wait(lambda:js("return document.querySelector('#cards article')?.textContent.includes(arguments[0])",c['cve']))
        assert js("return document.querySelector('#q').value===arguments[0]",c['cve'])
        print('Browser smoke: desktop and mobile center, radar navigation, direct CVE link and local preferences OK.')
    finally:
        if sid:
            try:call('/session/'+sid,method='DELETE')
            except Exception:pass
        proc.terminate()
        try:proc.wait(timeout=5)
        except subprocess.TimeoutExpired:proc.kill()
        server.shutdown();server.server_close()

if __name__=='__main__':run()
