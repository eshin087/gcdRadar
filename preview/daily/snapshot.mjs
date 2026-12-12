import fs from 'node:fs';
import {buildStack, knownExploitedCves, CRITICAL_DAYS, CRITICAL_MIN} from '../../lib/panel/stack.ts';
import {catalogMatchers, norm} from '../../lib/catalog/match.ts';
import {ancestorsOf} from '../../lib/catalog/index.ts';
import {affectedByCve} from '../../lib/catalog/affected.ts';
import {withLifecycle} from '../../lib/lifecycle.ts';
import {buildNews} from '../../lib/panel/news.ts';
import {readPayload} from '../../components/internet/useInternet.ts';
import {buildTour} from '../../components/internet/tour.ts';
import {onMap} from '../../components/internet/globe/geo.ts';
import {summarize} from './summary.mjs';
const production=process.argv.includes('--publish-daily');
const where = production?'data':'out/preview-snapshot';
const read = (file) => JSON.parse(fs.readFileSync(where+'/'+file+'.json','utf8'));
const iso=read(production?'runs':'sweep').at(-1).finished_at, today=iso.slice(0,10);
const all=fs.readdirSync(where+'/incidents').filter(f=>f.endsWith('.json')).flatMap(f=>read('incidents/'+f.slice(0,-5))).filter(i=>i.status==='published').map(i=>withLifecycle(i,today));
const kev=read('stats/kev'), recent=read('stats/cves-recent'), fixes=read('stats/fixes');
const affected=affectedByCve(fixes);
const stack=buildStack(all,kev.entries,today,iso,{criticals:recent.cves, affected});

// The original tile keeps only the first eight rows. Expand truncated lists
// with the same catalog rules and check every list against the source total.
const exploited=knownExploitedCves(all,kev.entries);
const start=new Date(Date.parse(iso)-CRITICAL_DAYS*86400000).toISOString();
const pool=recent.cves.filter(c=>c.score>=CRITICAL_MIN && c.published>start && c.published<=iso && !exploited.has(c.id));
const matchers=catalogMatchers().map(m=>({...m,parents:ancestorsOf(m.entry)}))
  .sort((a,b)=>(b.parents.length+Number(b.entry.level==='product'))-(a.parents.length+Number(a.entry.level==='product')));
function expandedCriticals(c){
  if(c.crit===c.crits.length)return c.crits;
  const group=matchers.filter(m=>m.entry.key===c.key||m.parents.some(p=>p.key===c.key));
  const found=[];
  for(const row of pool){
    const names=affected.get(row.id);
    const m=group.find(x=>names?.length?names.some(a=>x.columns(a.vendor,a.product)):x.describes(row.description));
    if(m||(!group.length&&names?.some(a=>norm(a.vendor)===norm(c.vendor)))){
      found.push({id:row.id,score:row.score,published:row.published.slice(0,10),name:m?.entry.name||c.label});
    }
  }
  if(found.length!==c.crit||!c.crits.every(t=>found.some(x=>x.id===t.id))){
    throw new Error('Critical list mismatch for '+c.key);
  }
  return found.sort((a,b)=>b.score-a.score);
}

// Merge the CERT-EU write-up into the existing advisory for this preview only.
const duplicate = all.find(i=>i.id==='AIR-2026-2577');
const canonical = all.find(i=>i.id==='AIR-2026-2510');
if (duplicate && canonical) canonical.sources = [...canonical.sources,...duplicate.sources];
const records = all.filter(i=>i!==duplicate || !canonical).map(i=>({
  id:i.id, alias:i===canonical?duplicate?.id:undefined, slug:i.slug, title:i.title, summary:i.summary, date:i.first_reported,
  year:i.incident_date?.slice(0,4), role:i.type, lane:i.lane, severity:i.severity, state:i.state,
  products:i.products, cves:i.cve_ids, sources:i.sources.slice(0,5).map(s=>[s.publisher,s.url])
})).sort((a,b)=>b.date.localeCompare(a.date));
const seen=new Map(records.map(i=>['/incidents/'+i.slug,i]));
const cves=recent.cves.map(c=>({id:c.id,score:c.score,version:c.version,description:c.description,date:c.published.slice(0,10)}));
const products=stack.candidates.map(c=>({
  key:c.key,label:c.label,level:c.level,vendor:c.vendor,
  terms:[...(c.aka||[]),...(c.also||[])].join(' '),
  items:c.items.filter(t=>!duplicate||t.href!=='/incidents/'+duplicate.slug).map(t=>({
    kind:t.kind, name:t.name, cves:t.cves, date:t.date, id:seen.get(t.href)?.id
  })),
  crits:expandedCriticals(c)
}));
const ref=Object.fromEntries(fixes.entries.map(e=>[e.cve,e.links?.find(s=>s.url?.startsWith('https://')&&['advisory','patch'].includes(s.kind))?.url]));
const known=kev.entries.filter(x=>x.added>new Date(Date.parse(today)-90*86400000).toISOString().slice(0,10)).map(x=>({
  id:x.cve,date:x.added,name:x.name,product:x.product,vendor:x.vendor,due:x.due,ref:ref[x.cve]
}));
const incidents=all.filter(r=>r!==duplicate);
const news=buildNews(incidents,stack,iso);
const summary=summarize({iso,incidents,known,recent,hibp:read('stats/hibp')});
const registries=production?JSON.parse(fs.readFileSync('preview/daily/registries.json','utf8')):read('registries');
if(!production&&registries.asOf!==today)throw new Error('Refresh the registry snapshot for '+today);
summary.registries=registries;
const internet=production?null:readPayload(read('internet'));
const globe=production?null:{
  tour:buildTour(internet), context:internet.attacks.ddos.routes.filter(onMap),
  updated:internet.radar_updated, captured:internet.generated_at
};
export const data={iso,today,products,records,cves,known,news,globe,summary,dates:{nvd:recent.fetched_at,kev:kev.fetched_at}};
if(production){
  fs.mkdirSync('public/data',{recursive:true});
  fs.writeFileSync('public/data/daily.json',JSON.stringify(data));
  console.log('Daily homepage:',today,products.length,'products',records.length,'reports');
}
