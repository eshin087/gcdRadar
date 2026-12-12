import { cveEnd, countableBreach } from '../../lib/home.ts';
import { patchTuesday } from '../../lib/panel/week.ts';
import { isDisclosedIncident } from '../../lib/counting.ts';
import { verifiedHistory } from './breaches.mjs';

const day=86400000;
const stamp=t=>new Date(t).toISOString();
const ymd=t=>stamp(t).slice(0,10);

// Each plotted point is a list of indexes into the same immutable snapshot.
// Rolling NVD bins end at the feed timestamp. KEV supplies calendar dates.
function week(rows,time,end){
  const bins=Array.from({length:14},(_,i)=>({
    date:ymd(end-(13-i)*day), indices:[]
  }));
  rows.forEach((r,i)=>{
    const age=end-time(r);
    if(age<0||age>14*day)return;
    const bucket=13-Math.min(13,Math.max(0,Math.ceil(age/day)-1));
    bins[bucket].indices.push(i);
  });
  return {bins:bins.slice(7),previous:bins.slice(0,7).flatMap(b=>b.indices).length,end:stamp(end)};
}
export function summarize({iso,recent,known,incidents,hibp}){
  const today=iso.slice(0,10);
  const cutoff=cveEnd({cvesRecent:recent},new Date(iso));
  const cves=week(recent.cves,r=>Date.parse(r.published),cutoff);
  // Put date-only rows inside their calendar day, away from rolling-window boundaries.
  const kev=week(known,r=>Date.parse(r.date+'T12:00:00Z'),Date.parse(today+'T23:59:59Z'));
  const patch=incidents.filter(i=>i.state==='live'&&i.lane==='patch'&&i.severity>=3&&
    !isDisclosedIncident(i)&&['partial','unpatched'].includes(i.patch_status)).map(i=>i.id);
  const reported=incidents.filter(r=>r.severity>=3&&!isDisclosedIncident(r)&&r.first_reported>=kev.bins[0].date&&r.first_reported<=today);
  const byAI=reported.filter(i=>i.type==='ai_enabled_attack').map(i=>i.id);
  const onAI=reported.filter(i=>i.type==='attack_on_ai').map(i=>i.id);
  const history=verifiedHistory(hibp,countableBreach,today);
  return {kev,cves,patch,byAI,onAI,history,patchDay:patchTuesday(today),hibpTime:hibp.fetched_at};
}
