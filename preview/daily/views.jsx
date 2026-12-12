import {useState} from 'react';
import {Icon,Link,Search,Empty,Panel} from './ui';
import {data,fmt,labels,roles,lanes,kevLink,nvdLink} from './model';
import {site} from './links';
import {studies} from './signals';
import {Meter} from '../../components/home/Score';

function Record({r,field}){
  if(field==='review')return <details className="record">
    <summary><span><small>{r.catalog?'Listed by HIBP':'Published'} {r.date} · {r.sources[0][0]}</small><b>{r.name}</b></span><Icon id="down"/></summary>
    <p>{r.summary}</p>
    <div className="sources">{r.sources.map(([name,url])=><Link key={url} url={url}>{name}</Link>)}</div>
  </details>;
  if(field==='notice')return <article className="registryrow">
    <small>Reported {r.date}{r.category?' · '+r.category:''}</small><b>{r.name}</b>
  </article>;
  if(r.accounts!=null)return <details className="record">
    <summary><span><small>{field==='occurred'?'Breach '+r.occurred:'Added '+r.date} · {fmt(r.accounts)} accounts</small><b>{r.name}</b>
      {r.ai&&<small className="linkrole">{[r.ai.attacker&&'Attacker used AI',r.ai.app&&'AI app data exposed'].filter(Boolean).join(' · ')}</small>}</span><Icon id="down"/></summary>
    <p>Breach date {r.occurred} · Added {r.date}</p>
    {r.ai?.attacker&&<p>{r.ai.attacker}</p>}
    {r.ai?.app&&<p>{r.ai.app}</p>}
    {r.ai?.caveat&&<p>{r.ai.caveat}</p>}
    {!r.ai&&<p>AI involvement is unknown in this review.</p>}
    <div className="sources"><Link url={'https://haveibeenpwned.com/Breach/'+encodeURIComponent(r.id)}>Have I Been Pwned</Link>
      {r.ai?.source&&<Link url={r.ai.source}>Company disclosure</Link>}</div>
  </details>;
  const incident=!!r.lane;
  const days=r.due&&Math.max(1,Date.parse(r.due+'T23:59:59Z')-Date.parse(r.date));
  const used=days&&Math.round(10*(Date.parse(data.iso)-Date.parse(r.date))/days);
  const links=r.sources || (r.name?[['CISA KEV',kevLink(r.id)],['Vendor reference',r.ref]].filter(x=>x[1]):[['NVD',nvdLink(r.id)]]);
  return <details className="record">
    <summary><span><small>{field==='due'?'Due '+r.due:r.date} · {r.id} {incident?' · '+lanes[r.lane]:r.score!=null?' · CVSS '+(r.version?'v'+r.version+' ':'')+r.score.toFixed(1):''}</small>
      {field==='due'&&<small className="timeleft"><Meter cells={used} tone={3}/> {r.match?'My stack':''}</small>}
      <b>{r.title||r.name||r.description}</b></span><Icon id="down"/></summary>
    {r.summary&&<p>{r.summary}</p>}{r.due&&<p>CISA due date · {r.due}</p>}
    {incident&&<p>{[roles[r.role],...r.cves].filter(Boolean).join(' · ')}</p>}
    <div className="sources">{incident&&<a href={site('/incidents/'+r.slug)}>Full report →</a>}{links.map(([label,url],i)=><Link key={i} url={url}>{label}</Link>)}</div>
  </details>;
}

export function Results({selection,close}){
  const {rows,title,note,href,label}=selection;
  const [q,query]=useState(''),[limit,more]=useState(18);
  const needle=q.trim().toLowerCase();
  const filtered=needle?rows.filter(r=>[r.title,r.name,r.id,r.alias,r.description,r.summary,r.vendor,r.product,r.category,r.date,...(r.cves||[]),...(r.products||[])].join(' ').toLowerCase().includes(needle)):rows;
  return <Panel title={title} sub={note} close={close} footer={<>
    <button className="plain" onClick={close}>Back to Today</button>
    {selection.url?<Link url={selection.url}>Official registry</Link>:
      <a href={site(href||'/trends#web')}>{label||'Full trends'} <Icon id="arrow"/></a>}</>}>
    {rows.length>5&&<Search query={q} change={v=>{query(v);more(18)}} placeholder="Filter this list"/>}
    <div className="boardcount">{fmt(filtered.length)}{needle?' of '+fmt(rows.length):''} {filtered.length===1?'record':'records'}</div>
    <div className="resultsbox">{filtered.slice(0,limit).map(r=><Record key={r.id} r={r} field={selection.field}/>)}</div>
    {!filtered.length&&<Empty title={rows.length?'No matching records':'No records in this period'}>
      {!rows.length&&selection.origin==='hibp'&&<p>Missing evidence does not rule out AI involvement.</p>}
    </Empty>}
    {filtered.length>limit&&<button className="secondary loadmore" onClick={()=>more(limit+40)}>Show more records</button>}
  </Panel>;
}

const ibm='https://www.sentia.ca/Portals/0/Users/018/18/18/Cost%20of%20a%20Data%20Breach%20Report%202026.pdf';
const releases=['https://newsroom.ibm.com/2025-07-30-ibm-report-13-of-organizations-reported-breaches-of-ai-models-or-applications%2C-97-of-which-reported-lacking-proper-ai-access-controls','https://newsroom.ibm.com/2026-07-29-ibm-study-one-in-four-malicious-breaches-are-ai-enabled%2C-costing-companies-6-million-on-average'];
const candidates=data.records.filter(r=>r.severity===4&&r.lane==='breach'&&roles[r.role]&&r.year>='2023'&&r.year<='2026');
export function Trends(){
  const [cases,change]=useState(false);
  const [scope,set]=useState(['2026','ai_enabled_attack']);
  const viewed=candidates.filter(r=>r.year===scope[0]&&r.role===scope[1]);
  return <>
    <p>Attacker use and incidents involving AI systems can overlap. Read each measure separately.</p>
    <div className="filters boardtabs"><button aria-pressed={!cases} onClick={()=>change(false)}>Industry studies</button><button aria-pressed={cases} onClick={()=>change(true)}>Public reports</button></div>
    {!cases?<><div className="pair">{studies.map((s,i)=><section className={'rail benchmark b'+i} key={s.title}>
      <div className="micro">IBM / Ponemon · Report year</div><h2>{s.title}</h2>
      {s.values.map((v,j)=><div key={j} className="barrow"><div><b>{2025+j}</b><strong>{v}%</strong> {s.groups[j]}</div><div className="track"><div style={{width:(v/30*100)+'%'}}/></div></div>)}
      <small className="micro" style={{display:'block',marginTop:10,color:'var(--dim)'}}>Chart scale · 0–30%</small>
      <p>{s.description}</p><Link url={ibm+'#page='+s.page}>Read the study</Link>
    </section>)}</div>
    <section className="method"><h3>What the studies measured</h3>
      <p>These percentages describe participating organizations that experienced a breach. They cannot tell us how many breaches worldwide were caused by AI.</p>
      <p><Link url={releases[0]}>2025 study</Link> · 600 organizations · March 2024 through February 2025</p>
      <p><Link url={releases[1]}>2026 study</Link> · 602 organizations · March 2025 through February 2026</p>
    </section></>:<>
      <div className="method"><h3>Reports awaiting review</h3><p>{candidates.length} high-impact records in the breach category have an AI tag. They include fraud and other losses. These are candidates for review, so we cannot treat them as confirmed breaches or infer a change in prevalence. Select a year to read the underlying reports.</p></div>
      <div className="pair casepair">{Object.entries(roles).map(([role,title],i)=><section key={role} className={'rail benchmark b'+i}><h3>{title}</h3>
        {['2023','2024','2025','2026'].map(year=>{
          const count=candidates.filter(x=>x.year===year&&x.role===role).length;
          return <button className="case" key={year} onClick={()=>set([year,role])} aria-pressed={scope[0]===year&&scope[1]===role}><span>{year}{year==='2026'?' YTD':''}</span><span className="track"><span style={{width:count/60*100+'%'}}/></span><b>{count}</b></button>;
        })}</section>)}</div>
      <h3 className="boardcount">{scope[0]} · {roles[scope[1]]} · {viewed.length} reports</h3>
      <div className="resultsbox">{viewed.map(r=><Record key={r.id} r={r}/>)}</div>
      {!viewed.length&&<p>No candidates in this snapshot.</p>}
    </>}
  </>;
}
export function Alerts({settings,update,list,days,demo,go}){
  const {sync,digest,urgent,time}=settings;
  const rows=list.filter(r=>!r.reviewed&&(digest||(urgent&&!r.level)));
  const choices=[
    ['sync','Sync my stack','Preview an optional account with shared history and email.'],
    ['digest','Morning briefing','Include open matches and suggested next steps.'],
    ['urgent','Urgent changes','Immediate alerts for Act today matches.']
  ];
  return <>
    <div className="pair alerts">
      <section className="rail"><h2>Preferences</h2>
        {choices.map(([key,title,sub])=><div className="pref" key={key}>
          <label><span><b>{title}</b><small>{sub}</small></span><input type="checkbox" role="switch" aria-label={title} checked={settings[key]} onChange={()=>update({...settings,[key]:!settings[key]})}/></label>
          {key==='digest'&&digest&&<label className="time">Local delivery time<input type="time" value={time} onChange={e=>update({...settings,time:e.target.value})}/></label>}
        </div>)}<p className="hint">Preferences are saved in this browser.</p>
      </section>
      <section className="rail mail"><div className="kicker"><Icon id={sync?'mail':'bell'}/>{sync?'Email preview':'In-app preview'}</div>
        <h2>{digest?'Your '+(time||'morning')+' briefing':urgent?'Urgent alerts':'Alerts paused'}</h2>
        <p>{demo?'Example stack':'My stack'} · Last {days} {days===1?'day':'days'}</p>
        {(digest||urgent)?<>
          <p>{rows.length} open {rows.length===1?'match':'matches'}{urgent&&digest?' · '+rows.filter(r=>!r.level).length+' urgent':''}</p>
          {rows.slice(0,4).map(x=><div className="mailrow" key={x.id}><span className={'c'+x.level}>{labels[x.level]}</span> {x.title}<small>{x.id}</small></div>)}
          {rows.length>4&&<p>+ {rows.length-4} more</p>}
          <button className="primary" onClick={()=>go('today')}>Review my stack <Icon id="arrow"/></button>
        </>:<p>Enable a briefing or urgent alerts to see what you would receive.</p>}
      </section>
    </div>
  </>;
}
