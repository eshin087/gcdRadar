// Keep a single source for homepage counters, chart bins and drawers.
import {data,date,records} from './model.js';
const {summary}=data;
// Report-year benchmarks are distinct from counted incidents. The drawer
// and the homepage use the same values, populations and source references.
export const studies=[
  {title:'Attackers used AI',values:[16,25],groups:['of breaches studied','of malicious breaches'],description:'IBM reports a 56% relative rise. The two reports describe their breach populations differently.',page:18},
  {title:'AI models or apps involved',values:[13,21],groups:['of organizations','of organizations'],description:'Up 8 percentage points among participating organizations. Another 6% were unsure in 2026.',page:21}
];
export function feed(mode,index){
  const nvd=mode==='cves',src=nvd?summary.cves:summary.kev;
  const bins=index==null?src.bins:[src.bins[index]];
  const rows=bins.flatMap(b=>b.indices.map(i=>data[mode][i])).reverse();
  rows.sort((a,b)=>b.date.localeCompare(a.date)||(b.score||0)-(a.score||0));
  const period=bins.length===1?date(bins[0].date):date(bins[0].date)+' – '+date(bins.at(-1).date);
  const note=nvd?(bins.length===1?'24 hours':'7 days')+' ending '+date(bins.at(-1).date)+' at '+src.end.slice(11,16)+' UTC · NVD':
    period+' · CISA calendar dates · Captured '+data.dates.kev.slice(11,16)+' UTC';
  return {rows,period,note,previous:src.previous,title:nvd?'New CVEs':'Known exploited vulnerabilities'};
}
export const lastDay=feed('cves',6);
export const cisaWeek=feed('known');
export const nvdWeek=feed('cves');
export const critical={...nvdWeek,title:'Critical CVEs',rows:nvdWeek.rows.filter(r=>r.score>=9),note:nvdWeek.note+' · CVSS 9.0 and above'};
export const unpatched={title:'Exploited without a full patch',rows:summary.patch.map(id=>records[id]),note:'Active records with a partial fix or no known patch · '+date(data.today),href:'/live?lane=patch',label:'Full patch lane'};
export const breaches={title:'Verified breaches added this month',rows:summary.history.rows.filter(r=>r.date.startsWith(data.today.slice(0,7))),note:'Added to Have I Been Pwned through '+date(summary.hibpTime)+'. A breach can predate its listing.'};
export const aiReports=key=>({title:key==='byAI'?'Attacker use of AI':'Attacks on AI systems',
 rows:summary[key].map(id=>records[id]),note:'First reported '+cisaWeek.period+' · Exploitation or confirmed impact. This count includes incidents beyond data breaches.',
 href:'/trends#ai-security',label:'Full AI dashboard'});
