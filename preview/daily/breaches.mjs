// Reviewed by breach identifier. Never classify a record from the company
// name, an unrelated AI product, or a shared keyword. Roles can overlap.
const evidence={
  DoorDash2026:{
    attacker:'DoorDash reported that attackers used AI tools to access customer information.',
    source:'https://help.doordash.com/en-us/dashers/article/dx-november-2026-security-incident'
  },
  KomikoAI:{app:'The breach exposed prompts submitted to the comic generator along with account information.'},
  MyLovelyAI:{app:'The exposed data included user prompts and links to AI-generated images.'},
  CutiesAI:{
    app:'User prompts and links to generated images were exposed.',
    caveat:'HIBP lists March 2025 in its date field but March 2026 in the description. This chart follows the date field.'
  },
  Muah:{app:'The exposed data included image generation prompts tied to email addresses.'}
};
export function verifiedHistory(hibp,eligible,cutoff){
  const through=[cutoff,hibp.fetched_at.slice(0,10)].sort()[0];
  const byId=new Map();
  for(const b of hibp.breaches){
    if(!eligible(b)||b.added>through)continue;
    const row={id:b.name,name:b.title,date:b.added,occurred:b.breach_date,accounts:b.accounts,ai:evidence[b.name]};
    const prev=byId.get(row.id);
    if(prev && JSON.stringify(prev)!==JSON.stringify(row))throw new Error('Conflicting HIBP rows for '+row.id);
    byId.set(row.id,row);
  }
  return {through,rows:[...byId.values()]};
}
const monthName=m=>new Date(Date.UTC(2000,m,1)).toLocaleString('en-US',{month:'short',timeZone:'UTC'});
const iso=(y,m)=>new Date(Date.UTC(y,m,1)).toISOString().slice(0,10);

// Take the last *completed* UTC month. Compare the same number of months
// across years. Keep one extra bin for the earliest visible comparison.
export function series(history,field,monthly){
  const through=new Date(history.through+'T00:00:00Z');
  const end=new Date(Date.UTC(through.getUTCFullYear(),through.getUTCMonth(),0));
  const month=end.getUTCMonth(),year=end.getUTCFullYear(),length=monthly?12:5;
  return Array.from({length:length+1},(_,index)=>{
    const offset=index-length;
    const from=monthly?iso(year,month+offset):iso(year+offset,0);
    const until=monthly?iso(year,month+offset+1):iso(year+offset,month+1);
    const m=Number(from.slice(5,7))-1,y=from.slice(0,4);
    const label=monthly?monthName(m):y;
    const period=monthly?label+' '+y:month===11?y:(month===0?'Jan':'Jan–'+monthName(month))+' '+y;
    const rows=history.rows.filter(r=>r[field]>=from&&r[field]<until)
      .sort((a,b)=>b[field].localeCompare(a[field])||a.id.localeCompare(b.id));
    return {period,label,from,until,rows};
  });
}
export function aiLinks(rows){
  const attacker=rows.filter(r=>r.ai?.attacker);
  const app=rows.filter(r=>r.ai?.app);
  const unknown=rows.filter(r=>!r.ai?.app&&!r.ai?.attacker);
  return {attacker,app,unknown};
}
