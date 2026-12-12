export const data = await unpack();
async function unpack() {
  const element = document.querySelector('#snapshot');
  if(!element){
    const res=await fetch('/data/daily.json',{cache:'no-cache'});
    if(!res.ok)throw new Error('Could not load daily briefing');
    return res.json();
  }
  const bytes=Uint8Array.from(atob(element.textContent),c=>c.charCodeAt(0));
  element.remove();
  return new Response(new Blob([bytes]).stream().pipeThrough(new DecompressionStream('gzip'))).json();
}
const index=(list,key='id')=>Object.fromEntries(list.map(x=>[x[key],x]));
export const catalog=index(data.products,'key'), records=index(data.records), known=index(data.known), cves=index(data.cves);
export const daysBack=n=>new Date(Date.parse(data.today)-n*86400000).toISOString().slice(0,10);
export const date=d=>new Date(d.slice(0,10)+'T12:00:00Z').toLocaleDateString('en-GB',{timeZone:'UTC',day:'numeric',month:'short'});
export const fmt=n=>n.toLocaleString('en-US');
export const kevLink=id=>'https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve='+id;
export const nvdLink=id=>'https://nvd.nist.gov/vuln/detail/'+id;
export const name=k=>({'big-ip':'F5 BIG-IP APM'}[k] || catalog[k].label);
export const profiles={
  teamcity:{unknown:'Deployment unknown',local:'On-premises · 2026.2.1',cloud:'TeamCity Cloud',fixed:'On-premises · 2026.2.3'},
  'big-ip':{unknown:'VDI profile unknown',enabled:'17.5.0 · VDI enabled',disabled:'VDI disabled'},
  'windows-server':{unknown:'Version & IIS unknown',server:'2022 · IIS role unknown',iis:'2022 · IIS update missing',disabled:'2022 · IIS disabled'}
};
export const example={teamcity:'local','big-ip':'unknown','windows-server':'server'};
export const presets={
  'Microsoft':['windows-server','exchange-server','microsoft-365','entra-id','azure'],
  'Network':['big-ip','pan-os','fortios','cisco-secure-email'],
  'Developer':['teamcity','github-actions','node-js','vite'],
  'Linux':['linux','ubuntu','rhel']
};
export const desc=(k,v)=>profiles[k]?.[v] || (catalog[k].level==='vendor'?'Vendor watch':'Product watch');
export const labels=['Act today','Verify','Plan','Reviewed'];
export const lanes={patch:'Vulnerabilities',breach:'Breaches',supply_chain:'Supply chain',research:'Research'};
export const roles={ai_enabled_attack:'Attacker used AI',attack_on_ai:'AI system involved'};
const specifics={
  'CVE-2026-136858':{key:'teamcity',product:'JetBrains TeamCity',vendor:'JetBrains',source:'https://blog.jetbrains.com/teamcity/2026/12/cve-2026-136858/',
    skip:{cloud:'TeamCity Cloud is outside the on-premises advisory.',fixed:'TeamCity 2026.2.3 is a fixed version for this advisory.'},
    match:v=>v==='local',change:'Added to CISA’s known exploited list',
    why:yes=>yes?'Your selected server runs 2026.2.1 on-premises. No security patch plugin is recorded.':'JetBrains identifies affected on-premises builds. Check your deployment and branch.',
    next:yes=>yes?'Check the security patch plugin, then upgrade to 2026.2.3 or a later fixed build on your branch.':'Check the JetBrains advisory for your branch. Verify the security patch plugin or update to the appropriate fixed build.'},
  'CVE-2026-145717':{key:'big-ip',product:'F5 BIG-IP APM',vendor:'F5 advisory',source:'https://my.f5.com/manage/s/article/K000163963',extra:['CERT-EU','https://cert.europa.eu/publications/security-advisories/2026-025'],
    skip:{disabled:'The selected configuration has VDI disabled. This advisory requires a VDI profile.'},
    match:v=>v==='enabled',change:'Engineering hotfixes available for listed builds',
    why:yes=>yes?'The selected 17.5.0 build and enabled VDI profile match the advisory.':'This advisory applies to specific builds with a VDI profile configured. Your VDI status is unknown.',
    next:yes=>(yes?'Use the F5 hotfix for this build.':'Confirm the APM build and VDI profile, then check F5’s hotfix table.')+' Follow F5 guidance to assess possible prior compromise.'},
  'CVE-2026-105519':{key:'windows-server',product:'Windows Server',vendor:'Microsoft',source:'https://www.microsoft.com/en-us/msrc/blog/2026/12/customer-guidance-for-the-out-of-band-iis-security-update-cve-2026-105519',
    skip:{disabled:'IIS is disabled in the selected configuration. Check other servers separately.'},
    match:v=>v==='iis',change:'Out-of-band IIS security update released',
    why:yes=>yes?'IIS is enabled on the selected Windows Server 2022 system and its update is missing.':'Microsoft lists affected Windows builds. The server role and update status determine whether you need to act.',
    next:yes=>yes?'Apply Microsoft’s update for the installed build. Prioritize internet-facing IIS servers.':'Check whether IIS is enabled and confirm the update status against Microsoft’s guidance.'}
};
export function queue(picks,days,reviewed){
  const items=new Map(), exclusions=[];
  for(const key of Object.keys(picks)){
    const c=catalog[key];
    const rows=[...c.items,...c.crits.map(t=>({date:t.published,kind:'critical',cves:[t.id],name:t.name}))];
    for(const t of rows){
      if(t.date<daysBack(days-1))continue;
      const ids=t.kind==='record'?[t.id]:t.cves;
      for(const id of ids){
        const prev=items.get(id);
        if(prev){prev.keys.push(key);continue;}
        items.set(id,{...t,id,keys:[key],entry:records[t.id]});
      }
    }
  }
  const list=[];
  for(const item of items.values()){
    const {id,kind,entry,keys}=item;
    const spec=specifics[id], k=known[id], cv=cves[id], critical=kind==='critical';
    const direct=spec&&keys.includes(spec.key), value=direct?picks[spec.key]:undefined;
    if(direct && spec.skip[value] && keys.length===1){exclusions.push({key:spec.key,id,reason:spec.skip[value]});continue;}
    const targeted=direct && !spec.skip[value];
    const firm=targeted && spec.match(value);
    const level=critical?2:firm?0:1;
    const title=targeted?spec.product+(value && value!=='unknown' && spec.key==='windows-server'?' 2022':''):item.name;
    const source=spec?[[spec.vendor,spec.source],spec.extra].filter(Boolean):k?.ref?[['Advisory',k.ref]]:[];
    if(k)source.push(['CISA KEV',kevLink(id)]);
    if(critical||k)source.push(['NVD',nvdLink(id)]);
    if(!spec&&entry?.sources?.length)source.push(...entry.sources.slice(0,2).filter(([p])=>!k||p!=='CISA'));
    const config=targeted?desc(spec.key,value):keys.map(name).join(', ');
    const change=spec?.change || (k?'Added to CISA’s known exploited list':critical?'Critical vulnerability published by NVD':'New incident report');
    const why=targeted?spec.why(firm):'Matched '+keys.map(name).join(', ')+' by catalog name. Confirm the specific product, version and configuration.';
    const next=targeted?spec.next(firm):critical?'Review the affected versions and vendor guidance before scheduling maintenance.':k?'Check affected builds and follow the vendor’s remediation guidance.':'Check the original reporting for evidence that applies to your environment.';
    const token=id+'@'+keys.map(x=>x+'='+picks[x]).sort().join('|');
    list.push({...item,level,title,config,change,why,next,source,due:k?.due,token,reviewed:!!reviewed[token],
      context:!spec?(k?.name||cv?.description||entry?.summary):'',score:cv?.score,version:cv?.version});
  }
  list.sort((a,b)=>a.level-b.level || (a.due||'z').localeCompare(b.due||'z') || b.date.localeCompare(a.date));
  return {list,exclusions};
}
const norm=s=>s.toLowerCase().replace(/[^a-z0-9]+/g,' ').trim();
export function lookup(q){
  const search=norm(q);
  const words=search.split(' ').filter(s=>!/^(\d{4}|\d{1,2})$/.test(s));
  const parts=search.split(' ');
  while(parts.length>1 && /^\d+$/.test(parts.at(-1)))parts.pop();
  const base=parts.join(' ');
  return data.products.map(t=>{
    const label=norm(t.label), names=norm([t.label,name(t.key),t.key,t.vendor,t.terms].join(' '));
    const exact=[label,norm(t.key),norm(name(t.key))];
    const rank=exact.includes(search)?0:exact.includes(base)?1:label.startsWith(search)?2:label.includes(search)?3:4;
    return {t,rank,match:!search||rank<4||(words.length>0 && words.every(w=>names.includes(w)))};
  }).filter(x=>x.match).sort((a,b)=>a.rank-b.rank).map(x=>x.t);
}
