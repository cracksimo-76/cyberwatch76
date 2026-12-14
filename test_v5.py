import datetime as dt, unittest, tempfile, json
from unittest.mock import patch
from pathlib import Path
import center,enrich,collect,anticipation
NOW=dt.datetime(2026,1,1,12,tzinfo=dt.timezone.utc)
C='CVE-2025-12345'; C2='CVE-2025-12346'
def fixture():
    n={'source':'NIST – NVD','cves':[C],'title':'FICTIF test','date':NOW.isoformat(),'description':'Description test','url':'https://nvd.nist.gov/vuln/detail/'+C,'score':9.2,'tech':['Linux'],'cvss_metrics':[{'version':'3.1','source':'nvd','score':9.2}]}
    k={'source':'CISA – KEV','cves':[C],'title':'FICTIF test','date':NOW.isoformat(),'url':'https://www.cisa.gov/','action':'Vérifier','score':None}
    b={'source':'CERT-FR','cves':[C,C2],'title':'FICTIF bulletin','date':NOW.isoformat(),'score':9.2,'exploited':True,'url':'https://cert.cyber.gouv.fr/'}
    return {'items':[n,k,b],'configured':list(collect.SOURCES),'sources':{s:{'ok':True,'time':NOW.isoformat(),'count':2,'warning':''} for s in collect.SOURCES},'last_run':NOW.isoformat(),'technologies':['Linux']}
class Tests(unittest.TestCase):
 def test_no_propagation(self):
    rows,g=center.cards_from(fixture(),{},NOW); a={x['cve']:x for x in rows}; self.assertEqual(len(a),2); self.assertEqual(a[C]['priority'],'P1'); self.assertEqual(a[C2]['priority'],'NQ'); self.assertIsNone(a[C2]['score']); self.assertFalse(a[C2]['kev'])
 def test_cna_preserves_version_range(self):
    raw={'cveMetadata':{'cveId':C,'state':'PUBLISHED'},'containers':{'cna':{'providerMetadata':{'shortName':'Test'},'affected':[{'product':'Test','versions':[{'version':'1','lessThan':'2','status':'affected'}]}],'solutions':[]}}}; r=enrich.parse_record(raw,C); self.assertEqual(r['affected'][0]['versions'][0]['lessThan'],'2'); self.assertEqual(r['solutions'],[])
 def test_mismatch(self):
    with self.assertRaises(ValueError):enrich.parse_record({'cveMetadata':{'cveId':C2,'state':'PUBLISHED'}},C)
 def test_source_failure(self):
    f=fixture();f['sources']['CISA – KEV']['ok']=False; rows,g=center.cards_from(f,{},NOW); self.assertNotIn('CISA – KEV',g); self.assertTrue(next(x for x in rows if x['cve']==C)['kev'])
 def test_baseline_and_change(self):
    f=fixture(); f['items']=f['items'][:1]; rows,g=center.cards_from(f,{},NOW); a,events,_=center.memory(rows,{},g,NOW); self.assertFalse(events); rows,g=center.cards_from(fixture(),{},NOW); _,events,comparable=center.memory(rows,a,g,NOW+dt.timedelta(hours=1));self.assertTrue(comparable);self.assertTrue(any('KEV' in z for e in events for z in e['changes']))
 def test_gap_no_false_change(self):
    rows,g=center.cards_from(fixture(),{},NOW); a,_,_=center.memory(rows,{},g,NOW); _,events,ok=center.memory(rows,a,g,NOW+dt.timedelta(hours=8));self.assertFalse(ok);self.assertFalse(events)
 def test_stale_epss(self):
    rows,g=center.cards_from(fixture(),{'date':'2025-12-01','ok':True,'values':{C2:.95}},NOW);self.assertIsNone(next(x for x in rows if x['cve']==C2)['epss'])
 def test_rss(self):
    xml=b'<rss version="2.0"><channel><item><title>Test</title><link>https://example.org/a</link><description>CVE-2025-12345</description><pubDate>Thu, 01 Jan 2026 12:00:00 GMT</pubDate></item></channel></rss>'; self.assertEqual(collect.rss('Gentoo Security',xml)[0]['cves'],[C])
 def test_no_notifications_secret(self):
    import notify
    with patch.dict('os.environ',{'NTFY_TOPIC':'','NTFY_TOKEN':''},clear=True):notify.run()
if __name__=='__main__':unittest.main()
