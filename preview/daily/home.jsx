import {useMemo,useRef,useState} from 'react';
import {BlockNumeral} from '../../components/hero/BlockNumeral';
import {Globe} from '../../components/internet/Globe';
import {countryName,plainName} from '../../components/internet/globe/geo';
import {Score} from '../../components/home/Score';
import {GlyphField} from '../../components/fx/glyph/GlyphField';
import {radarScope} from '../../components/fx/glyph/scenes/radarScope';
import {data,cves,date,fmt,name,desc,labels,nvdLink,kevLink} from './model';
import {Icon,Link,Panel} from './ui';
import {site} from './links';
import {cisaWeek,nvdWeek,lastDay,unpatched,critical,breaches,aiReports,studies} from './signals';

import {useInternet} from '../../components/internet/useInternet';
import {buildTour} from '../../components/internet/tour';
import {onMap} from '../../components/internet/globe/geo';
import {INTERNET_API} from '../../lib/site';
const {news}=data;
const week=cisaWeek.rows;
const due=data.known.filter(r=>r.due&&r.due>=data.today)
  .sort((a,b)=>a.due.localeCompare(b.due)||(cves[b.id]?.score||0)-(cves[a.id]?.score||0));
const product=r=>r.product.toLowerCase().startsWith(r.vendor.split(' ')[0].toLowerCase())?r.product:r.vendor+' '+r.product;
const stories=news.top.map(slug=>news.rows.find(r=>r.slug===slug)).filter(Boolean);
function World(){
  const {data:live}=useInternet(data.globe?undefined:INTERNET_API);
  const globe=useMemo(()=>live?{tour:buildTour(live),context:live.attacks.ddos.routes.filter(onMap),captured:live.generated_at}:data.globe,[live]);
  if(!globe?.tour.length)return <section className="world"><small>Internet activity unavailable</small></section>;
  return <WorldTour key={globe.captured} globe={globe}/>;
}
function WorldTour({globe}){
  const sight=globe.tour.map(s=>{
  if(s.route)return {title:'DDoS flood · '+s.window,place:plainName(s.route.origin_name)+' → '+plainName(s.route.target_name),
    stat:s.route.share.toFixed(1)+'%',text:'of DDoS attacks blocked by Cloudflare'};
  if(s.kind==='hijack')return {title:'Route hijack · 24h',place:plainName(countryName(s.hijacker.country))+' → '+plainName(countryName(s.victim.country)),
    stat:s.event.prefix_count,text:'address blocks in the reported event'};
  if(s.kind==='outage')return {title:'Outage · 7 days',place:s.event.location,stat:date(s.event.since),text:s.event.cause?'Reported cause – '+s.event.cause:'Reported network disruption'};
  return {title:'Web traffic · '+s.window,place:plainName(s.origin.name),stat:s.origin.share.toFixed(1)+'%',text:'of requests blocked by Cloudflare’s web firewall'};
});
  const api=useRef(null);
  const [i,focus]=useState(0);
  const item=sight[i];
  return <section className="world" aria-label="Internet events at capture">
    <Globe stops={globe.tour} context={globe.context} running onFocus={focus} controlRef={api}/>
    <div className="caption">
      <div className="micro">{item.title}</div>
      <b>{item.place}</b><strong>{item.stat}</strong><p>{item.text}</p>
      <div className="dots">{sight.map((s,j)=><button aria-label={'Show '+s.title+', '+s.place} aria-pressed={i===j} key={j} onClick={()=>api.current?.focus(j)}><span/></button>)}<small>{i+1} / {sight.length}</small></div>
      <small className="credit"><a href="https://radar.cloudflare.com/" target="_blank" rel="noreferrer">Cloudflare Radar</a>
        <br/>{date(globe.captured)} {globe.captured.slice(11,16)} UTC · <a href="https://creativecommons.org/licenses/by-nc/4.0/" target="_blank" rel="noreferrer">CC BY-NC 4.0</a></small>
    </div>
  </section>;
}
export function Frame({title,children}){
  return <div className="frame"><h2>{title}</h2><i/>{children}</div>;
}

export function Overview({work,demo,picks,open,jump,days}){
  const pending=work.list.filter(r=>!r.reviewed);
  const urgent=pending.filter(r=>!r.level);
  function all(){open(cisaWeek)}
  return <div className="overview">
    <section className="verdict">
      <div className="stamp"><i/>{date(data.today)} {data.today.slice(0,4)} <span>· Snapshot</span></div>
      <h1>What’s being<br/> exploited now</h1>
      <div className="totals">
        <button onClick={()=>jump(-1)}><b>{fmt(pending.length)}</b><span>{!Object.keys(picks).length?'products selected':demo?'open in example stack':'open in my stack'}</span></button>
        <button onClick={()=>jump(0)}><b>{urgent.length}</b><span>to act on today</span></button>
        <button onClick={()=>open(unpatched)}><b>{unpatched.rows.length}</b><span>exploited, no full patch</span></button>
        <button onClick={()=>open(lastDay)} title={lastDay.note}><b>{fmt(lastDay.rows.length)}</b><span>new CVEs in 24h</span></button>
      </div>
      <div className="summarylinks"><a className="jump" href={site('/live')}>Live board <Icon id="arrow" size={15}/></a><span className="sr-only">Stack window {days} days</span></div>
    </section>
    <section className="weekcount">
      <div className="micro">New this week<i/><span>CISA KEV</span></div>
      <button className="matrix" onClick={all} aria-label={'View '+week.length+' KEV additions this week'}><BlockNumeral value={week.length}/></button>
      <p>Known exploited vulnerabilities</p>
      <div className="trendline"><b>{cisaWeek.period}</b> · {cisaWeek.previous} last week</div>
      <button className="jump" onClick={all}>View all {week.length} <Icon id="arrow" size={15}/></button>
    </section>
    <World/>
  </div>;
}

export function StackBar({picks,work,demo,days,range,edit,selected,apply}){
  const [showAll,expand]=useState(false);
  const keys=Object.keys(picks);
  return <section className="stackbar" aria-label="Stack summary">
    <Frame title={demo?'Example stack':'My stack'}>
      <span className="stacksize">{keys.length} {keys.length===1?'product':'products'}</span>
      <label className="period"><select aria-label="Review period" value={days} onChange={e=>range(+e.target.value)}>
        {[1,3,7,14,30,90].map(n=><option value={n} key={n}>{n===1?'Today':'Last '+n+' days'}</option>)}</select><Icon id="down" size={14}/></label>
      <button className="primary" onClick={edit}><Icon id="edit" size={16}/>Edit stack</button>
    </Frame>
    <div className="stackgrid">
      {keys.slice(0,showAll?keys.length:6).map(k=>{
        const rows=work.list.filter(r=>r.keys.includes(k)),pending=rows.filter(x=>!x.reviewed);
        const lead=pending[0],tier=lead?.level??(rows.length?3:4);
        return <button className={'stackitem c'+tier} key={k} aria-pressed={selected===k}
          aria-label={'Filter by '+name(k)+' · '+pending.length+' open'} onClick={()=>apply(k,rows.length&&!pending.length?3:-1)}>
          <i className="dot"/><b>{name(k)}</b>
          <span className="state">{labels[tier]||'No matches'}{pending.length>1?' '+pending.length:''}</span>
          <small>{desc(k,picks[k])}</small>
          {lead?.score!=null&&<span className="risk" title={'CVSS v'+lead.version+' · '+lead.id}><Score score={lead.score} meter/></span>}
        </button>;
      })}
    </div>
    {keys.length>6&&<button className="plain" onClick={()=>expand(!showAll)}>{showAll?'Show fewer products':'See all '+keys.length+' products'}</button>}
  </section>;
}
export function Deadlines({work,show,open}){
  const hits=new Set(work.list.map(x=>x.id));
  const upcoming=due.map(r=>({...r,match:hits.has(r.id),score:cves[r.id]?.score}));
  const next=upcoming.filter(r=>r.due===due[0]?.due).slice(0,4);
  const all=()=>open({title:'Upcoming CISA deadlines',rows:upcoming,field:'due',
    note:'Federal remediation dates. Bars show the share of the original CISA window that has elapsed.',
    href:'/live?lane=patch',label:'Full patch lane'});
  return <section className="deadlines">
    <Frame title="Next due"><button onClick={all}>View all {due.length} <Icon id="arrow" size={14}/></button></Frame>
    {next.length?<><div className="duehead"><b>{date(next[0].due)}</b><span>CISA deadline</span><span>CVSS</span></div>
      {next.map(r=><button className="deadline" title={r.id} key={r.id} onClick={()=>show(r)}>
        <span>{product(r)}</span>{r.match&&<small>My stack</small>}
        {r.score!=null?<Score score={r.score}/>:<span className="noscore" aria-label="Score unavailable">–</span>}
      </button>)}
    </>:<p className="hint">No upcoming deadlines in this snapshot.</p>}
  </section>;
}
export function News({work,show,open}){
  const [tab,select]=useState(0);
  const matches=new Set(work.list.flatMap(r=>[r.entry?.slug,r.id]).filter(Boolean));
  const mine=news.rows.filter(r=>matches.has(r.slug)||r.cves.some(c=>matches.has(c)));
  const rows=[stories,news.rows.filter(r=>r.lane==='breach'),news.rows.filter(r=>r.type!=='not_ai'),mine][tab];
  const topics=['All topics','Breaches','AI','My stack'];
  const all=()=>open({title:tab?topics[tab]+' stories':'Top stories',rows:rows.map(r=>data.records.find(v=>v.slug===r.slug)),
    note:'This week’s shortlist · Open a report for sources and details.',href:'/live',label:'Full live board'});
  return <section className="headlines">
    <Frame title="Top stories">
      <label className="period"><select aria-label="Filter stories" value={tab} onChange={e=>select(+e.target.value)}>
        {topics.map((t,i)=><option key={t} value={i}>{t}</option>)}
      </select><Icon id="down" size={14}/></label>
    </Frame>
    {!rows.length&&<p className="hint">No matching stories in this week’s shortlist.</p>}
    {rows.slice(0,3).map(r=>{
      const record=data.records.find(v=>v.slug===r.slug);
      return <button className="headline" key={r.slug} onClick={()=>show(record)}>
        <b>{r.title.replace(/^CVE-\d+-\d+:\s*/i,'')}</b>
        <small>{r.by[0]} <span>·</span> {date(r.created)}</small>
      </button>;
    })}
    {rows.length>3?<button className="jump" onClick={all}>View all {rows.length} <Icon id="arrow" size={14}/></button>:
      <a className="jump" href={site('/live')}>Live board <Icon id="arrow" size={14}/></a>}
  </section>;
}
export function QuickLook({record,work,close}){
  const kev=!!record.name, cv=cves[record.id];
  const incident=kev?data.records.find(i=>i.cves.includes(record.id)):record;
  const hit=work.list.find(x=>x.id===record.id||record.cves?.includes(x.id));
  const links=kev?[[ 'CISA KEV',kevLink(record.id)],['NVD',nvdLink(record.id)],['Vendor reference',record.ref]]:record.sources;
  return <Panel title="Quick look" sub={record.id+' · '+(kev?'Added to KEV ':'First reported ')+date(record.date)}
    close={close} footer={<><button className="plain" onClick={close}>Back to Today</button>
      <a href={incident?site('/incidents/'+incident.slug):nvdLink(record.id)}>{incident?'Full report':'NVD record'} <Icon id="arrow"/></a></>}>
    <section className="quick">
      <h2>{record.title||record.name}</h2>
      {record.summary&&<p>{record.summary}</p>}
      {kev&&<div className="facts"><span>CISA due {date(record.due)}</span>
        {cv?.score!=null&&<span>CVSS v{cv.version} <Score score={cv.score} meter/></span>}</div>}
      {hit&&<><h3>{hit.reviewed?'Reviewed':labels[hit.level]} · {hit.config}</h3><p>{hit.why}</p><h3>Next step</h3><p>{hit.next}</p></>}
      {kev&&!hit&&<p>Check vendor guidance for affected builds. The CISA deadline applies to covered US federal agencies.</p>}
      <h3>Sources</h3><div className="sources">{(hit&&kev?hit.source:links).filter(s=>s[1]).map(([label,url],i)=><Link url={url} key={i}>{label}</Link>)}</div>
    </section>
  </Panel>;
}
const aiBy=aiReports('byAI'),aiOn=aiReports('onAI');
const accounts=breaches.rows.reduce((n,b)=>n+b.accounts,0);
const compact=new Intl.NumberFormat('en-US',{notation:'compact',maximumFractionDigits:1});
const patchDate=data.summary.patchDay;
const daysToPatch=Math.round((Date.parse(patchDate)-Date.parse(data.today))/86400000);
export function Week({children,open}){
  return <section className="week">
    <Frame title="This week"><a href={site('/briefing')}>Briefing</a><a href={site('/trends')}>All trends <Icon id="arrow" size={14}/></a></Frame>
    <div className="weekbody">
      <div className="factslist">
        <button onClick={()=>open(nvdWeek)} title={nvdWeek.note}><b>{fmt(nvdWeek.rows.length)}</b>CVEs published<span>vs {fmt(nvdWeek.previous)} prior week</span></button>
        <button onClick={()=>open(critical)} title={critical.note}><b>{fmt(critical.rows.length)}</b>Critical CVEs<span>CVSS 9.0 or higher</span></button>
        <button onClick={()=>open(cisaWeek)} title={cisaWeek.note}><b>{week.length}</b>Added to KEV<span>vs {cisaWeek.previous} prior week</span></button>
        <button onClick={()=>open(breaches)} title={fmt(accounts)+' accounts · '+breaches.note}><b>{breaches.rows.length}</b>HIBP listings this month<span>{compact.format(accounts)} accounts</span></button>
        <a href={site('/briefing')}><b>{daysToPatch}</b>Days to Patch Tuesday<span>{date(patchDate)} {patchDate.slice(0,4)}</span></a>
      </div>
      {children}
      <div className="scopebox">
        <GlyphField className="scope hp-radar" label={news.exploited+' exploited records in seven days'} scene={()=>radarScope(news.contacts)}
          cell={5} glow={0.34} exposure={1.15} still={1.6} bg={[7/255,9/255,14/255]}/>
        <p>{news.exploited} new exploitation reports · <em>{news.impact} with confirmed impact</em></p>
      </div>
    </div>
    <div className="aibrief">
      <Frame title="AI and security"><a href={site('/trends#ai-security')}>Full AI dashboard <Icon id="arrow" size={14}/></a></Frame>
      <div className="aigrid">
        <div><p className="micro">Incident reports · {cisaWeek.period}</p>
          <button onClick={()=>open(aiBy)}><b>{aiBy.rows.length}</b>Attacker used AI <Icon id="arrow" size={14}/></button>
          <button onClick={()=>open(aiOn)}><b>{aiOn.rows.length}</b>Attacks on AI systems <Icon id="arrow" size={14}/></button>
          <small>Includes reported exploitation and confirmed harm. Some incidents involved no data breach.</small>
        </div>
        <div className="studies"><p className="micro"><span>IBM breach studies</span><span>2025</span><span>2026</span></p>
          {studies.map(s=><button key={s.page} onClick={()=>open('ai')}>
            <span>{s.title}</span>{s.values.map((v,i)=><b key={i} title={v+'% '+s.groups[i]}>
              <span className="sr-only">{2025+i} </span>{v}%<span className="sr-only"> {s.groups[i]}</span>
            </b>)}<Icon id="arrow" size={14}/>
          </button>)}
          <small>The studies use different groups. Select a row to see who was counted. Neither study measures how many breaches AI caused worldwide.</small>
        </div>
      </div>
    </div>
  </section>;
}
