"""Generate rolling reports from the current public data and observed event history."""
from pathlib import Path
import datetime as dt, json, html
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.pagesizes import A4
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
from reportlab.lib.enums import TA_LEFT
ROOT=Path(__file__).resolve().parent; SITE=ROOT/'site'
def make(data,days):
    now=dt.datetime.fromisoformat(data['generated']); cutoff=(now-dt.timedelta(days=days)).isoformat(); cards=[c for c in data['cards'] if cutoff<=c['date']<=data['generated']]; events=[e for e in data['events'] if cutoff<=e['time']<=data['generated']]; a=data['audit']; path=SITE/f'rapport-{days}j.pdf'
    styles=getSampleStyleSheet(); styles.add(ParagraphStyle(name='SmallV',fontName='Helvetica',fontSize=9,leading=13,textColor=colors.HexColor('#34465a')))
    def p(s,style='BodyText'): return Paragraph(html.escape(str(s)),styles[style])
    story=[p('VIGIROK / Renseignement cyber public','Title'),p(f'Rapport décisionnel · {days} jours glissants','Heading2'),p('Généré le '+now.strftime('%d/%m/%Y %H:%M UTC'),'SmallV'),Spacer(1,12),p('Synthèse','Heading2'),p(f'{len(cards)} CVE distinctes dans les données actuellement conservées ; {sum(c["kev"] for c in cards)} figurent dans KEV ; {sum(c["score"] is not None and c["score"]>=9 and not c["kev"] for c in cards)} autres CVE critiques. {len(events)} changements observés.'),p(f'Sources déclarées opérationnelles : {a["good"]}/{a["total"]}. Historique disponible : {a["history_hours"]} créneaux horaires. Ces chiffres ne mesurent ni l’exposition réelle ni toutes les menaces mondiales.'),p('Actions à envisager','Heading2'),p('Examiner KEV en premier, puis les CVSS élevés/critiques et les signaux EPSS. Vérifier les versions réellement installées et les correctifs auprès des éditeurs avant décision.'),p('Priorités publiques — sélection de 25 CVE au maximum','Heading2')]
    for c in cards[:25]:
        story.extend([p(c['cve']+' · '+c['priority']+' · '+('CVSS '+str(c['score']) if c['score'] is not None else 'CVSS non disponible'),'Heading3'),p(c['title'][:220]),p(c['reason'],'SmallV'),p('https://www.cve.org/CVERecord?id='+c['cve'],'SmallV')])
    story.extend([p('Changements observés — sélection de 20','Heading2')]+[p(e['cve']+' : '+' ; '.join(e['changes']),'SmallV') for e in events[-20:]]+[p('Limites et méthode','Heading2'),p('Rapport glissant calculé sur les publications actuellement conservées, non un journal exhaustif des événements. Les données manquantes et sources indisponibles peuvent limiter les résultats. Les scores et probabilités ne sont pas un risque organisationnel. Traductions automatiques à vérifier dans les textes officiels.')])
    def footer(canvas,doc):
        canvas.setFont('Helvetica',8); canvas.setFillColor(colors.HexColor('#52637a')); canvas.drawString(40,25,'VIGIROK · données publiques · rapport automatique'); canvas.drawRightString(A4[0]-40,25,str(doc.page))
    SimpleDocTemplate(str(path),pagesize=A4,rightMargin=42,leftMargin=42,topMargin=42,bottomMargin=42,title=f'VIGIROK - {days} jours',author='VIGIROK').build(story,onFirstPage=footer,onLaterPages=footer)
if __name__=='__main__':
    d=json.loads((SITE/'center.json').read_text()); [make(d,n) for n in (1,7,30)]
