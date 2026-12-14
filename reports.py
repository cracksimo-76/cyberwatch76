"""Executive reports from observed public data; no extrapolation of missing history."""
from pathlib import Path
import datetime as dt, json, html, collections
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.pagesizes import A4
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, KeepTogether, PageBreak
from reportlab.graphics.shapes import Drawing, Rect, String
from anticipation import stamp
ROOT=Path(__file__).resolve().parent; SITE=ROOT/'site'
NAVY=colors.HexColor('#11283D'); TEAL=colors.HexColor('#087F83'); MUTED=colors.HexColor('#53677A')
def ranked(cards):
    return sorted(cards,key=lambda c:(('P1','P2','NQ','P3').index(c['priority']),-(c['score'] if c['score'] is not None else -1),-(c['epss'] if c['epss'] is not None else -1),-(stamp(c['date']).timestamp() if stamp(c['date']) else 0),c['cve']))
def make(data,days):
    now=dt.datetime.fromisoformat(data['generated']); cutoff=now-dt.timedelta(days=days)
    cards=ranked([c for c in data['cards'] if stamp(c['date']) and cutoff<=stamp(c['date'])<=now]); events=[e for e in data['events'] if stamp(e['time']) and cutoff<=stamp(e['time'])<=now]; a=data['audit']; path=SITE/f'rapport-{days}j.pdf'
    styles=getSampleStyleSheet(); styles.add(ParagraphStyle(name='SmallV',fontName='Helvetica',fontSize=9,leading=13,textColor=MUTED));styles.add(ParagraphStyle(name='KPI',fontName='Helvetica-Bold',fontSize=22,leading=27,textColor=NAVY));styles['Heading2'].textColor=NAVY;styles['Heading3'].textColor=NAVY;styles['Title'].textColor=NAVY;styles['Title'].alignment=0
    def p(s,style='BodyText'): return Paragraph(html.escape(str(s)),styles[style])
    def table(rows,widths):
        t=Table(rows,colWidths=widths,repeatRows=1,hAlign='LEFT');t.setStyle(TableStyle([('BACKGROUND',(0,0),(-1,0),colors.HexColor('#E5EFF1')),('VALIGN',(0,0),(-1,-1),'TOP'),('LEFTPADDING',(0,0),(-1,-1),8),('RIGHTPADDING',(0,0),(-1,-1),8),('TOPPADDING',(0,0),(-1,-1),6),('BOTTOMPADDING',(0,0),(-1,-1),6),('LINEBELOW',(0,0),(-1,-1),.35,colors.HexColor('#D6E0E7'))]));return t
    counts=collections.Counter(c['priority'] for c in cards);critical=sum(c['score'] is not None and c['score']>=9 and not c['kev'] for c in cards)
    story=[p('VIGIROK  /  INTELLIGENCE CYBER','Title'),p('Rapport décisionnel | '+('24 heures glissantes' if days==1 else f'{days} jours glissants'),'Heading2'),p('Généré le '+now.strftime('%d/%m/%Y %H:%M UTC')+'  |  Données publiques uniquement','SmallV'),Spacer(1,12),table([[p(x,'SmallV') for x in ('CVE distinctes','Présentes dans KEV','Autres critiques','Sources OK')],[p(x,'KPI') for x in (len(cards),counts['P1'],critical,f'{a["good"]}/{a["total"]}')]], [127]*4),Spacer(1,10),p('Synthèse exécutive','Heading2'),p(f'{counts["P1"]} CVE à examiner immédiatement selon KEV ; {counts["P2"]} à examiner prioritairement. {counts["NQ"]} restent à qualifier. {len(events)} changements observés.'),p('La priorité est publique : elle ne constitue pas un diagnostic de risque pour une organisation.'),p('Répartition des priorités','Heading2')]
    drawing=Drawing(505,105); maxn=max(1,len(cards))
    for i,(k,label,col) in enumerate([('P1','Examen immédiat','#B83F49'),('P2','Examen prioritaire','#C48930'),('NQ','À qualifier','#718096'),('P3','Surveillance','#437EAB')]):
        y=82-i*24;drawing.add(String(0,y+3,k+'  '+label,fontName='Helvetica',fontSize=9,fillColor=NAVY));drawing.add(Rect(145,y,300,13,fillColor=colors.HexColor('#E9EEF2'),strokeColor=None));drawing.add(Rect(145,y,300*counts[k]/maxn,13,fillColor=colors.HexColor(col),strokeColor=None));drawing.add(String(452,y+3,str(counts[k]),fontName='Helvetica',fontSize=10,fillColor=NAVY))
    story += [drawing,p('Décisions et vérifications à engager','Heading2'),p('1. Examiner les CVE KEV et vérifier les produits et versions réellement présents. 2. Examiner les autres CVE critiques et les signaux EPSS. 3. Consulter les avis éditeurs et faire qualifier les CVE sans score.'),p('Couverture et limites','Heading2'),p(f'{a["good"]}/{a["total"]} sources déclarées opérationnelles au dernier contrôle ; {a["history_hours"]} créneau(x) horaire(s) conservé(s). Les rapports glissants couvrent les publications disponibles, sans garantie de continuité ou d’exhaustivité.'),p(f'Enrichissement sur 24 h : {a.get("recent_records",0)}/{data["counts"]["recent"]} fiches officielles disponibles ; {a.get("recent_measures",0)} mesures publiées identifiées. Les traductions automatiques sont à vérifier.'),PageBreak(),p('Technologies et alertes prioritaires','Title')]
    tech=collections.Counter(t for c in cards for t in c.get('tech',[])); story += [p('Technologies les plus mentionnées (catégories non exclusives)','Heading2'),table([[p('Technologie','SmallV'),p('CVE','SmallV')]]+[[p(t),p(n)] for t,n in tech.most_common(6)] if tech else [[p('Aucune catégorie disponible'),p('—')]], [400,108]),p('Sélection de 25 CVE maximum','Heading2'),p('Ordre : priorité publique, gravité disponible, EPSS, date. Les scores inconnus restent signalés.','SmallV')]
    for c in cards[:25]:
        story.append(KeepTogether([p(c['cve']+'  |  '+c['priority']+'  |  CVSS '+str(c['score'] if c['score'] is not None else 'N/D'),'Heading3'),p(c['title'][:210]),p(c['reason'],'SmallV'),p('https://www.cve.org/CVERecord?id='+c['cve'],'SmallV')]))
    story += [p('Changements observés (20 derniers au maximum)','Heading2')]+[p(e['cve']+' : '+' ; '.join(e['changes']),'SmallV') for e in events[-20:]]+[p('Aucun changement observé dans les données disponibles.' if not events else 'Consulter la chronologie complète dans VIGIROK.','SmallV')]
    intel=data.get('intelligence',{})
    story += [PageBreak(),p('Renseignement cyber stratégique','Title'),p('Publications officielles, distinctes des statistiques CVE. Les rapports peuvent décrire plusieurs événements et ne constituent pas un décompte d’attaques.')]
    for source in intel.get('sources',[]):story.append(p(source['name']+' : '+source['status'],'SmallV'))
    intel_rows=[r for r in intel.get('items',[]) if stamp(r.get('date')) and cutoff<=stamp(r['date'])<=now]
    for r in intel_rows[:10]:
        story.append(KeepTogether([p(r['title'],'Heading3'),p(r['source']+' | '+r['date'][:10]+' | '+('Original anglais' if r.get('lang')=='en' else 'Français'),'SmallV'),p(r['url'],'SmallV')]))
    if not intel_rows:story.append(p('Aucun rapport récupéré dans la période demandée. Cela ne démontre pas une absence de menace.'))
    def footer(canvas,doc):
        w,h=A4;canvas.setStrokeColor(TEAL);canvas.line(42,h-26,w-42,h-26);canvas.setFont('Helvetica',8);canvas.setFillColor(MUTED);canvas.drawString(42,25,'VIGIROK  |  Veille publique  |  Rapport automatique');canvas.drawRightString(w-42,25,str(doc.page))
    SimpleDocTemplate(str(path),pagesize=A4,rightMargin=43,leftMargin=43,topMargin=42,bottomMargin=42,title=f'VIGIROK - {days} jours',author='VIGIROK').build(story,onFirstPage=footer,onLaterPages=footer)
if __name__=='__main__':
    d=json.loads((ROOT/'.center-full.json').read_text()); [make(d,n) for n in (1,7,30)]
