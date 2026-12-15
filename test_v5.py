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
class RC2Tests(unittest.TestCase):
 def test_recent_budget(self):
    recent=[dict(cve=f'CVE-2025-{10000+i}',recent=True,priority='P2',score=9,date=NOW.isoformat()) for i in range(90)]
    old=[dict(cve=f'CVE-2002-{10000+i}',recent=False,priority='P1',score=9,date='2002-01-01T00:00:00+00:00') for i in range(90)]
    q=enrich.select_queue(recent+old,{},NOW,60);self.assertEqual(sum(c['recent'] for c in q),48);self.assertEqual(len(q),60)
 def test_budget_fills_and_backoff(self):
    x=dict(cve=C,recent=True,priority='P1',date=NOW.isoformat());y=dict(cve=C2,recent=False,priority='P1',date=NOW.isoformat())
    self.assertEqual(enrich.select_queue([x,y],{C:{'checked':NOW.isoformat(),'record':{'state':'PUBLISHED'}}},NOW,60),[y])
 def test_redhat_mapping(self):
    row={'source':'Red Hat Security','url':'https://access.redhat.com/errata/RHSA-2026:1234'}
    raw={'document':{'tracking':{'id':'RHSA-2026:1234'}},'vulnerabilities':[{'cve':C},{'cve':C2},{'title':'not a CVE'}]}
    self.assertEqual(collect.editor_refs(row,json.dumps(raw).encode()),[C,C2]);raw['document']['tracking']['id']='RHSA-2026:9999'
    with self.assertRaises(ValueError):collect.editor_refs(row,json.dumps(raw).encode())
 def test_gentoo_mapping(self):
    row={'source':'Gentoo Security','url':'https://security.gentoo.org/glsa/202601-01'}
    raw=f'<!DOCTYPE html><html><title>GLSA 202601-01</title><a href="https://nvd.nist.gov/vuln/detail/{C}">CVE</a><a href="https://example.org/{C2}">other</a></html>'.encode()
    self.assertEqual(collect.editor_refs(row,raw),[C])
 def test_glossary(self):
    import translate_fr
    self.assertEqual(translate_fr.glossary('Cisco network switch','interrupteur réseau'),'commutateur réseau');self.assertEqual(translate_fr.glossary('power switch','interrupteur'),'interrupteur')
 def test_shards(self):
    rows,_=center.cards_from(fixture(),{},NOW)
    with tempfile.TemporaryDirectory() as d:
      root=Path(d);site=root/'site';site.mkdir();payload={'generated':NOW.isoformat(),'cards':rows}
      with patch.object(center,'ROOT',root),patch.object(center,'SITE',site):center.write_site(payload)
      validate_site(site)
      index=json.loads((site/'center.json').read_text());self.assertNotIn('description',index['cards'][0]);self.assertEqual(len(index['cards']),2)
 def test_memory_two_cycles(self):
    rows,g=center.cards_from(fixture(),{},NOW);state,_,_=center.memory(rows,{},g,NOW)
    with tempfile.TemporaryDirectory() as d:
      path=Path(d)/'state.json';anticipation.save(path,state);old=anticipation.load(path,{})
      _,_,ok=center.memory(rows,old,g,NOW+dt.timedelta(hours=1));self.assertTrue(ok)

class RC3Tests(unittest.TestCase):
 def test_legacy_history_quarantined(self):
    rows,g=center.cards_from(fixture(),{},NOW)
    old={'last_run':(NOW-dt.timedelta(hours=1)).isoformat(),'good':list(g),'records':{},'events':[{'cve':C,'time':NOW.isoformat(),'changes':['Nouvelle présence KEV observée','Hausse CVSS']}]}
    state,events,ok=center.memory(rows,old,g,NOW)
    self.assertFalse(ok);self.assertFalse(events);self.assertEqual(state['events'][0]['changes'],['Hausse CVSS'])
 def test_old_kev_date_not_new(self):
    f=fixture();f['items']=f['items'][:1];rows,g=center.cards_from(f,{},NOW);old,_,_=center.memory(rows,{},g,NOW)
    f=fixture();f['items'][1]['date']='2024-01-01T00:00:00+00:00';rows,g=center.cards_from(f,{},NOW)
    _,events,_=center.memory(rows,old,g,NOW+dt.timedelta(hours=1));self.assertFalse(events)
    _,old_ant=anticipation.build({'items':f['items'][:1],'sources':f['sources'],'configured':f['configured']}, {},NOW,{'ok':False})
    stats,_=anticipation.build(f,old_ant,NOW+dt.timedelta(hours=1),{'ok':False});self.assertFalse(stats['events'])
 def test_kev_outage_and_recovery(self):
    f=fixture();f['items']=f['items'][:1];f['sources']['CISA – KEV']['ok']=False;rows,g=center.cards_from(f,{},NOW);old,_,_=center.memory(rows,{},g,NOW)
    rows,g=center.cards_from(fixture(),{},NOW);_,events,_=center.memory(rows,old,g,NOW+dt.timedelta(hours=1));self.assertFalse(events)
 def test_new_cve_kev_with_catalog_evidence(self):
    f=fixture();f['items']=[];rows,g=center.cards_from(f,{},NOW);old,_,_=center.memory(rows,{},g,NOW)
    rows,g=center.cards_from(fixture(),{},NOW);_,events,_=center.memory(rows,old,g,NOW+dt.timedelta(hours=1));self.assertEqual(len(events),1);self.assertEqual(events[0]['cve'],C)

class QualityTests(unittest.TestCase):
 def test_redhat_documented_endpoint(self):
    row={'source':'Red Hat Security','url':'https://access.redhat.com/errata/RHSA-2026:1234'}
    raw=json.dumps({'document':{'tracking':{'id':'RHSA-2026:1234'}},'vulnerabilities':[{'cve':C}]}).encode()
    with patch.object(collect,'fetch',return_value=raw) as fetch:
      refs,url=collect.redhat_refs(row);self.assertEqual(refs,[C]);self.assertTrue(url.endswith('/2026/rhsa-2026_1234.json'));fetch.assert_called_once_with(url)
    with patch.object(collect,'fetch',side_effect=[OSError('unavailable'),raw]):
      self.assertTrue(collect.redhat_refs(row)[1].endswith('RHSA-2026:1234.json'))
 def test_product_name_protected(self):
    import translate_fr as tr
    self.assertFalse(tr.translation_valid('Vite is affected','Les puces sont affectées'))
    self.assertTrue(tr.translation_valid('Vite is affected','Vite est affecté'))
    self.assertIn('Vite',tr.translate_safe('Vite is affected',lambda s:s.replace('is affected','est affecté')))
    self.assertEqual(tr.translate_safe('Vite is affected',lambda s:'Les puces sont affectées'),'')
 def test_cve_protected(self):
    import translate_fr as tr
    self.assertFalse(tr.translation_valid('Vite '+C,'Vite '+C2))

class CatalogTests(unittest.TestCase):
 def test_kev_source_identity(self):
    raw={'count':1,'vulnerabilities':[{'cveID':C,'vendorProject':'Example','product':'Example','vulnerabilityName':'Fixture','shortDescription':'Other reference '+C2,'dateAdded':'2026-01-01'}]}
    self.assertEqual(collect.kev(json.dumps(raw).encode())[0]['cves'],[C])
    raw['count']=2
    with self.assertRaises(ValueError):collect.kev(json.dumps(raw).encode())
    raw['vulnerabilities']*=2
    with self.assertRaises(ValueError):collect.kev(json.dumps(raw).encode())
 def test_kev_complete_replacement(self):
    old=[{'source':'CISA – KEV','id':str(i)} for i in range(10)]+[{'source':'CERT-FR','id':'bulletin'}]
    new=[{'source':'CISA – KEV','id':str(i)} for i in range(1,10)]
    rows=collect.merge_source(old,'CISA – KEV',new)
    self.assertNotIn('0',[r['id'] for r in rows]);self.assertIn('bulletin',[r['id'] for r in rows])
    with self.assertRaises(ValueError):collect.merge_source(old,'CISA – KEV',new[:2])
    self.assertEqual(len(old),11)

class IntelligenceTests(unittest.TestCase):
 def test_dedicated_feed_filters_wrong_domain(self):
    import intelligence
    xml=b'<rss version="2.0"><channel><item><title>Fixture</title><link>https://cert.cyber.gouv.fr/cti/fixture/</link><pubDate>Thu, 01 Jan 2026 10:00:00 GMT</pubDate></item><item><title>Other</title><link>https://example.org/cti/fixture/</link><pubDate>Thu, 01 Jan 2026 10:00:00 GMT</pubDate></item></channel></rss>'
    self.assertEqual(len(intelligence.parse('CERT-FR — Menaces cyber',xml,NOW)),1)
 def test_invalid_intelligence_feed(self):
    import intelligence
    with self.assertRaises(ValueError):intelligence.parse('CERT-EU — Threat intelligence',b'<rss><channel/></rss>',NOW)

class NotificationQueueTests(unittest.TestCase):
 def test_queue_bounded_and_no_duplicate(self):
    import notify
    generated=NOW.isoformat()
    d={'generated':generated,'audit':{'baseline':True,'good':2},'cards':[{'cve':f'CVE-2025-{10000+i}','recent':True,'first_seen':generated,'kev':False,'score':7.5} for i in range(30)],'new_events':[],'new_cert':[]}
    s={'last_run':generated,'good':['NIST – NVD','CERT-FR']}
    seen,pending,batch=notify.build_queue(d,s,NOW)
    self.assertEqual(len(batch),25);self.assertEqual(len(pending),30)
    s['notified']={k:generated for k,_ in batch};s['pending_alerts']=pending
    d['cards']=[]
    _,pending,batch2=notify.build_queue(d,s,NOW)
    self.assertEqual(len(batch2),5);self.assertEqual(len(pending),5)
 def test_baseline_and_source_gate(self):
    import notify
    d={'generated':NOW.isoformat(),'audit':{'baseline':False,'good':1},'cards':[],'new_events':[],'new_cert':[{'id':'CERTFR-2026-ALE-001','kind':'Alerte CERT-FR'}]}
    s={'last_run':NOW.isoformat(),'good':['CERT-FR']}
    self.assertFalse(notify.build_queue(d,s,NOW)[2])
    d['audit']['baseline']=True
    self.assertEqual(len(notify.build_queue(d,s,NOW)[2]),1)
    s['good']=[]
    self.assertFalse(notify.build_queue(d,s,NOW)[2])
 def test_cert_new_and_no_initial_flood(self):
    f=fixture();f['items'].append({'source':'CERT-FR','kind':'Alerte CERT-FR','url':'https://cert.cyber.gouv.fr/alerte/CERTFR-2026-ALE-001/','date':NOW.isoformat()})
    known,new=center.cert_observations(f,{}, {'CERT-FR'},NOW,False)
    self.assertFalse(new);self.assertIn('CERTFR-2026-ALE-001',known)
    old={'cert_seen':{},'good':['CERT-FR']}
    _,new=center.cert_observations(f,old,{'CERT-FR'},NOW,True)
    self.assertEqual(len(new),1)

class UnifiedDecisionTests(unittest.TestCase):
 def test_radar_and_center_match(self):
    f=fixture();f['items'][0]['cves']=[C];f['items'][0]['score']=6.4
    eps={'date':NOW.date().isoformat(),'ok':True,'values':{C2:.2}}
    rows,_=center.cards_from(f,eps,NOW)
    stats,_=anticipation.build(f,{},NOW,eps)
    c=next(x for x in rows if x['cve']==C)
    c['record']={'affected':[{'versions':[{'status':'affected','version':'1'}]}],'solutions':[{'value':'Fixture'}]}
    result=center.finalize_radar(stats,rows)
    self.assertEqual(len(result['recent']),2)
    self.assertEqual(result['quality']['fields'][2][1],1)
    self.assertEqual(next(x for x in rows if x['cve']==C2)['priority'],'P2')
    self.assertEqual(result['pressure'][0],2)
    self.assertIn('CVE P1/P2',anticipation.render(result))
 def test_radar_mismatch_fails_closed(self):
    rows,_=center.cards_from(fixture(),{},NOW)
    stats,_=anticipation.build(fixture(),{},NOW,{'ok':False})
    rows[0]['priority']='NQ'
    with self.assertRaises(ValueError):center.finalize_radar(stats,rows)

class DetailTranslationTests(unittest.TestCase):
 def test_versions_and_directives(self):
    import detail_translation as d
    self.assertFalse(d.valid('Upgrade to 8.22.2 per BOD 26-04','Passer à 8.22.3 selon BOD 26-04'))
    self.assertFalse(d.valid('Apply BOD 26-04','Appliquer DBO 26-04'))
    self.assertTrue(d.valid('Upgrade to 8.22.2','Passer à 8.22.2'))
 def test_source_record_preserved(self):
    import detail_translation as d
    original={'solutions':[{'lang':'en','value':'Upgrade to 8.22.2'}],'workarounds':[]}
    c={'record':original,'priority':'P1','recent':True,'translated':True}
    with tempfile.TemporaryDirectory() as root:
      with patch.object(d,'CACHE',Path(root)/'cache.json'):
        result=d.apply([c],translator=lambda s:s.replace('Upgrade to','Passer à'))
    self.assertEqual(result['translated'],1)
    self.assertEqual(c['record']['solutions'][0]['value_fr'],'Passer à 8.22.2')
    self.assertNotIn('value_fr',original['solutions'][0])

class DocumentationTests(unittest.TestCase):
 def test_delta_zip(self):
    import io,zipfile
    buf=io.BytesIO()
    raw={'cveMetadata':{'cveId':C,'state':'PUBLISHED'},'containers':{'cna':{}}}
    with zipfile.ZipFile(buf,'w') as z:
      z.writestr('cves/2026/1xxx/'+C+'.json',json.dumps(raw))
      z.writestr('unrelated.json','invalid')
    self.assertEqual(set(enrich.delta_records(buf.getvalue(),{C})),{C})
    self.assertEqual(enrich.delta_records(buf.getvalue(),{C2}),{})
 def test_evidence_separated(self):
    from documentation import has_cpe_version,patch_refs
    c={'nvd_refs':[{'url':'https://example.org/fix','tags':['Patch']},{'url':'https://example.org/advice','tags':['Vendor Advisory']}]}
    self.assertEqual(len(patch_refs(c)),1)
    self.assertTrue(has_cpe_version([{'nodes':[{'cpeMatch':[{'vulnerable':True,'versionEndExcluding':'2.0'}]}]}]))
    self.assertFalse(has_cpe_version([{'nodes':[{'cpeMatch':[{'vulnerable':False,'versionEndExcluding':'2.0'}]}]}]))
    self.assertFalse(has_cpe_version({'negate':True,'cpeMatch':[{'vulnerable':True,'versionEndExcluding':'2.0'}]}))

def validate_site(site):
    index=json.loads((site/'center.json').read_text());expected={c['cve']:c['shard'] for c in index['cards']};actual={}
    assert len(expected)==len(index['cards']), 'duplicate index'
    for path in (site/'cve-details').glob('*.json'):
        d=json.loads(path.read_text());assert d['generated']==index['generated'], 'inconsistent generation'
        for c in d['cards']:
            assert c['cve'] not in actual,'duplicate detail';actual[c['cve']]=int(path.stem)
    assert expected==actual,'index/detail mismatch'
    print(f'V5: {len(actual)} fiches indexées et vérifiées.')
if __name__=='__main__':
 import sys
 if '--validate-site' in sys.argv:validate_site(Path(__file__).resolve().parent/'site')
 else:unittest.main()
