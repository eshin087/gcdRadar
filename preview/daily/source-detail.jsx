import {useState} from 'react';
import {fmt} from './model';
import {comparison,globalStudy,matchedPeriods,revised2025,sources} from './coverage';
import {Icon,Link,Panel} from './ui';

const signed=n=>n>0?'+'+fmt(n):n<0?'−'+fmt(-n):'0';
export function Change({bin,previous}){
  const change=comparison(bin,previous);
  return change?<div className="delta">
    <b>{change.delta===0?'No change':signed(change.delta)+(change.rate==null?'':' ('+signed(change.rate)+'%)')}</b>
    <small>vs {fmt(previous.count)} in {previous.period}</small>
  </div>:<small>First period shown</small>;
}

function MatchedPeriods(){
  const itrc=matchedPeriods.find(s=>s.id==='itrc');
  return <div className="matched">
    <p>Compare January through June in both years. Read across each row. The same event can appear in several sources.</p>
    <table aria-label="January through June by source">
      <thead><tr><th scope="col">Source</th><th scope="col">2025</th><th scope="col">2026</th><th scope="col">Change</th></tr></thead>
      <tbody>{matchedPeriods.map(s=><tr key={s.id}>
        <th scope="row">{s.name}<small>{s.metric}</small></th>
        <td>{fmt(s.previous.count)}</td><td>{fmt(s.current.count)}</td><td>{s.rate==null?'—':signed(s.rate)+'%'}</td>
      </tr>)}</tbody>
    </table>
    <section className="method">
      <h3>Same months, different results</h3>
      <p>ITRC counted more U.S. compromises. PRC grouped multiple filings into individual events and counted fewer. The publishers use different sources and definitions.</p>
      <p>These numbers use report dates, except for HIBP, which uses estimated breach dates. New disclosures can change earlier totals. None of the six series tracks attacker AI use consistently.</p>
      <div className="sources">
        <Link url={itrc.previous.url}>ITRC first half 2025</Link>
        <Link url={itrc.current.url}>ITRC first half 2026</Link>
        <Link url={matchedPeriods.find(s=>s.id==='prc').current.url}>PRC midyear report</Link>
      </div>
    </section>
  </div>;
}

export function Compare({pick,close}){
  const [aligned,setAligned]=useState(false);
  return <Panel title="Compare sources" sub="Breach reports · December 2026 snapshot" close={close}>
    <div className="toggle comparemode" role="group" aria-label="Comparison dates">
      <button aria-pressed={!aligned} onClick={()=>setAligned(false)}>Latest reports</button>
      <button aria-pressed={aligned} onClick={()=>setAligned(true)}>Jan–Jun only</button>
    </div>
    {aligned?<MatchedPeriods/>:<div className="sourcecompare">
      <p>One incident can appear in several sources. Choose a source to explore its history.</p>
      {sources.map(s=>{
        const b=s.visible.at(-1),prev=s.visible.at(-2);
        return <button key={s.id} onClick={()=>pick(s.id)}>
          <span className="micro">{s.name}<Icon id="arrow" size={16}/></span>
          <span className="sourcevalue"><b>{fmt(b.count)}</b> {s.metric}</span>
          <small>{b.period} · {fmt(prev.count)} in {prev.period}</small>
        </button>;
      })}
      <section className="method">
        <h3>Why do the totals differ?</h3>
        <p>ITRC tracks publicly reported compromises. PRC combines multiple government filings about the same event. The two also cover different months. State notices can already be in both series.</p>
        <p>The UK regulator counts reports of personal data breaches, including mistakes. HIBP only includes incidents in its catalog. None of these sources measures every breach worldwide.</p>
        <h3>Global context</h3>
        <p>Verizon’s 2026 study analyzed over 22,000 confirmed breaches across 145 countries. Its sample covers October 2024 through November 2025, before the calendar year shown here.</p>
        <Link url={globalStudy}>Verizon data breach report</Link>
      </section>
    </div>}
  </Panel>;
}

export function SourceDetail({source,bin,previous,close}){
  const breakdown=Object.entries(bin.breakdown||{}).sort((a,b)=>b[1]-a[1]);
  return <Panel title={source.metric} sub={source.publisher} close={close}
    footer={<><button className="plain" onClick={close}>Back to trends</button><Link url={bin.url||source.url}>Original source</Link></>}>
    <div className="sourcedetail">
      <div className="reading">
        <span><b>{fmt(bin.count)}</b><small>{bin.period}</small></span><Change bin={bin} previous={previous}/>
      </div>
      <p>{source.about}</p>
      {source.id==='itrc'&&<p>The quarter-end releases do not provide a count of AI use. A change in the number of reported compromises can reflect both reporting patterns and a change in activity.</p>}
      {source.id==='itrc'&&bin.label==='2026'&&<p>In July–September alone, ITRC reported 1,266 compromises, including 621 cyberattacks. It gave no attack vector for 549 compromises.</p>}
      {bin.filings&&<p>The source grouped {fmt(bin.filings)} filings into {fmt(bin.count)} distinct events in this period.</p>}
      {breakdown.length>0&&<>
        <div className="method"><h3>Incident types</h3>
          {!source.filter&&<p>{fmt(bin.cyber)} cyber reports · {fmt(bin.other)} non-cyber reports</p>}
        </div>
        {breakdown.map(([label,n])=><div className="typeline" key={label}><span>{label}</span><b>{fmt(n)}</b></div>)}
      </>}
      <p>{source.id==='uk'&&source.filter?'Only reports the ICO classified as cyber incidents are shown. The regulator is reviewing its classification.':source.note}</p>
      <div className="sources">
        <Link url={bin.url||source.url}>{source.id==='itrc'?bin.label+' Q3 report':'Source report'}</Link>
        {source.id==='itrc'&&previous&&<Link url={previous.url}>{previous.label} Q3 report</Link>}
        {source.id==='itrc'&&<Link url={revised2025}>Revised 2025 table</Link>}
        {source.csv&&<Link url={source.csv}>Source CSV</Link>}
      </div>
    </div>
  </Panel>;
}
