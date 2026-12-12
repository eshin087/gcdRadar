import {useState} from 'react';
import {fmt} from './model';
import {aiLinks} from './breaches.mjs';
import {caseGroups,reviewedCases} from './case-review';
import {getView,sources} from './coverage';
import {Change,Compare,SourceDetail} from './source-detail';
import {studies} from './signals';
import {Icon} from './ui';
import {Frame} from './home';

function Select({label,value,onChange,children}){
  return <label className="period"><select aria-label={label} value={value} onChange={e=>onChange(e.target.value)}>
    {children}
  </select><Icon id="down" size={14}/></label>;
}
function Switch({label,items,value,onChange}){
  return <div className="toggle" role="group" aria-label={label}>
    {items.map((t,i)=><button key={t} aria-pressed={value===i} onClick={()=>onChange(i)}>{t}</button>)}
  </div>;
}
const labels=['Attackers used AI','AI app data exposed','AI role unknown'];
function Evidence({open,source,bin,view}){
  const catalog=source.id==='hibp';
  const [tab,set]=useState(0);
  const groups=Object.values(aiLinks(bin.rows||[]));
  const ibm=tab===0 && !catalog;
  const cases=tab===1;
  const studyLabels=['of malicious breaches involved AI use by attackers','of organizations reported an AI model or app incident'];
  return <div className="evidence">
    <div className="aihead"><h3>AI involvement</h3>
      <Switch label="AI evidence" items={[catalog?'In HIBP':'IBM 2026',reviewedCases.length+' cases']} value={tab} onChange={set}/>
    </div>
    <div className={'roles'+(!cases&&catalog?'':' dual')}>
      {ibm&&studies.map((s,i)=><button key={s.page} onClick={()=>open('ai')}>
        <b>{s.values[1]}%</b><span>{studyLabels[i]}</span><Icon id="arrow" size={14}/>
      </button>)}
      {cases&&caseGroups.map(g=><button key={g.key} onClick={()=>open({field:'review',title:g.label,rows:g.rows,
        note:'Selected 2026 reports worldwide · '+g.note,href:'/trends#ai-security',label:'AI dashboard'})}>
        <b>{g.rows.length}</b><span>{g.label}</span><Icon id="arrow" size={14}/>
      </button>)}
      {!cases&&catalog&&groups.map((rows,j)=><button key={labels[j]} onClick={()=>view(rows,labels[j],
        j===2?'Unknown includes unreviewed cases.':caseGroups[j].note)}>
        <b>{rows.length}</b><span>{labels[j]}</span><Icon id="arrow" size={14}/>
      </button>)}
    </div>
    <small>{ibm?'IBM studied 602 organizations worldwide. The selected registry has no AI breakdown, so its AI count is unknown.':
      cases?'Selected global disclosures published in 2026. These examples are separate from the chart. Open a row for evidence.':
      'Partial review of the selected HIBP records. Unknown includes cases we haven’t assessed.'}</small>
  </div>;
}
export function BreachTrend({open}){
  const [id,select]=useState('itrc');
  const [filter,adjust]=useState(0);
  const [short,change]=useState(false);
  const [index,choose]=useState(null);
  const [drawer,show]=useState(null);
  const s=getView(id,short,filter),visible=s.visible,i=index??visible.length-1;
  const bin=visible[i],previous=i===0?s.prior:visible[i-1];
  const max=Math.max(1,...visible.map(b=>b.count));
  const close=()=>show(null);
  const pick=next=>{select(next);adjust(0);change(false);choose(null);close()};
  const basis=s.options?s.options[filter]:'Reported date';
  const view=(rows=bin.rows,title=s.metric,note)=>{
    if(!rows){show('report');return}
    open({rows,title,field:s.id==='hibp'?s.field:'notice',origin:s.id,
      note:bin.period+' · '+basis+' · '+(note||s.about),url:s.id==='hibp'?null:s.url});
  };
  return <section className="breachtrend" aria-label="Breach trends">
    <Frame title="Breach trends">
      <Select label="Breach data source" value={id} onChange={pick}>
        {sources.map(opt=><option key={opt.id} value={opt.id}>{opt.name}</option>)}
      </Select>
      <button className="comparelink" onClick={()=>show('compare')}>Compare sources <Icon id="arrow" size={14}/></button>
    </Frame>
    <div className="breachgrid">
      <div className="history">
        {s.interval&&<div className="plotsettings">
          {s.options?<Select label={id==='hibp'?'Group breaches by':'UK incident category'} value={filter} onChange={v=>adjust(+v)}>
            {s.options.map((key,j)=><option key={key} value={j}>{key}</option>)}
          </Select>:<small>By report date</small>}
          <Switch label="Comparison period" items={['Yearly',s.interval]} value={short?1:0} onChange={n=>{change(!!n);choose(null)}}/>
        </div>}
        <div className="reading" aria-live="polite">
          <button className="readtotal" onClick={()=>view()}><strong>{fmt(bin.count)}</strong>
            <span>{s.metric}<small>{bin.period}</small></span>
          </button>
          <Change bin={bin} previous={previous}/>
        </div>
        <div className={'barchart'+(short?' monthly':'')+(short&&id==='uk'?' quarterly':'')} aria-label="Select a period">
          {visible.map((b,n)=><button key={b.period} aria-label={b.period+', '+b.count+' '+s.metric} title={b.period+' · '+fmt(b.count)+' '+s.metric}
            aria-pressed={i===n} onClick={()=>choose(n)}>
            <span className="barfill" style={{height:Math.max(2,Math.round(75*b.count/max))+'%'}}><b>{fmt(b.count)}</b></span>
            <span className="axis">{b.label}</span>
          </button>)}
        </div>
        <div className="chartfoot">
          <small>{s.range}</small>
          <button onClick={()=>view()}>{bin.rows?'View '+fmt(bin.count)+' '+(bin.count===1?'record':'records'):bin.breakdown?'View breakdown':'View report'} <Icon id="arrow" size={14}/></button>
        </div>
      </div>
      <Evidence key={id} {...{open,bin,view}} source={s}/>
    </div>
    <div className="provenance">
      <a href={bin.url||s.url} target="_blank" rel="noreferrer">{s.publisher} <Icon id="external" size={12}/></a>
      <details key={id}><summary>How we count</summary>
        <p>{s.about}</p><p>{s.note}</p>
        <p>Coverage varies. Different registries may describe the same event, so we keep all totals separate. The IBM study covers March 2025 to February 2026. Its percentages cannot be multiplied by these counts.</p>
        <p>Case review dates refer to publication or HIBP listing. We count one event per case, including when a vendor and customer both report it. Exposed prompts alone do not establish attacker use of AI.</p>
        {s.csv&&<a href={s.csv} target="_blank" rel="noreferrer">Official CSV</a>}
        {id==='hibp'&&<><a href="https://haveibeenpwned.com/API/v3#BreachModel" target="_blank" rel="noreferrer">Field definitions</a> · <a href="https://creativecommons.org/licenses/by/4.0/" target="_blank" rel="noreferrer">CC BY 4.0</a></>}
      </details>
    </div>
    {drawer==='compare'&&<Compare {...{pick,close}}/>}
    {drawer==='report'&&<SourceDetail source={s} {...{bin,previous,close}}/>}
  </section>;
}
