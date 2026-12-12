import {feed} from './signals';
import {useMemo,useRef,useState} from 'react';
import {Overview,StackBar,News,Deadlines,Week,QuickLook} from './home';
import {BreachTrend} from './breach-trend';
import {Icon,Link,ProductIcon,Panel,Search,Empty} from './ui';
import {data,daysBack,date,name,labels,fmt,desc,profiles,lookup,presets,example,queue} from './model';

export function Editor({picks,save,close}){
  const [draft,set]=useState(picks);
  const [query,search]=useState('');
  const [more,expand]=useState(8);
  const [notice,warn]=useState('');
  const keys=Object.keys(draft), hits=lookup(query);
  function add(ids){
    const result={...draft};
    for(const k of ids){
      if(Object.keys(result).length>=40)break;
      result[k]??=(k==='windows-server' && query.includes('2022')?'server':'unknown');
    }
    set(result);search('');warn(ids.some(k=>!result[k])?'A stack can include up to 40 watches.':'');
  }
  function remove(k){
    const next={...draft};
    delete next[k];set(next);warn('');
  }
  const multi=/[;,]/.test(query);
  const parts=multi?query.split(/[,;]/).map(q=>q.trim()).filter(Boolean):[];
  const parsed=parts.map(q=>lookup(q).find(t=>[t.label,name(t.key),t.key,t.key==='windows-server'?'windows server 2022':''].some(v=>v.toLowerCase()===q.toLowerCase())));
  return <Panel close={close} title="Edit stack" sub="Choose products and versions to watch on this device." footer={<>
    <button className="plain" onClick={()=>{set(example);search('');warn('')}}><Icon id="undo"/>Restore example</button>
    <button className="primary" onClick={()=>save(draft)}><Icon id="check"/>Save stack</button>
  </>}>
    <Search query={query} change={q=>{search(q);expand(8)}} placeholder="Search or paste products"/>
    {!query&&<small className="pastehint">Separate products with commas when pasting a list.</small>}
    {query ? <div className="results">
      {multi?<><p>Recognized products</p><p>{parsed.filter(Boolean).map(x=>x.label).join(', ')||'No exact matches'}</p>
        {parsed.includes(undefined)&&<p>Unmatched — {parts.filter((_,i)=>!parsed[i]).join(', ')}</p>}
        <button className="secondary" disabled={!parsed.some(Boolean)} onClick={()=>add(parsed.filter(Boolean).map(x=>x.key))}>Add recognized products</button></>:
        <>{!hits.length&&<p>No match. Try the product or vendor name.</p>}
        {hits.slice(0,more).map(t=><button key={t.key} className="pick" disabled={!!draft[t.key]} onClick={()=>add([t.key])}>
          <span>{t.label}<small>{t.vendor} · {t.level}</small></span>{draft[t.key]?'Added':<Icon id="plus"/>}
        </button>)}
        {hits.length>more&&<button className="plain" onClick={()=>expand(more+25)}>Show more of {hits.length} matches</button>}</>}
    </div>:<><p className="micro">Quick add</p><div className="chips">{Object.entries(presets).map(([key,ids])=><button key={key} onClick={()=>add(ids)}><Icon id="plus" size={13}/>{key}</button>)}</div></>}
    {notice&&<p role="status">{notice}</p>}
    <div className="between pickhead"><h3>Watching <span className="sub">{keys.length} / 40</span></h3><button className="plain" onClick={()=>{set({});warn('')}}>Clear all</button></div>
    {keys.map(k=><div key={k} className="chosen">
      <ProductIcon product={k}/><div><b>{name(k)}</b>
      {profiles[k]?<select aria-label={name(k)+' configuration'} value={draft[k]} onChange={e=>set({...draft,[k]:e.target.value})}>
        {Object.entries(profiles[k]).map(([v,text])=><option value={v} key={v}>{text}</option>)}
      </select>:<small>{desc(k,draft[k])} · Confirm the version manually</small>}</div>
      <button className="icon" aria-label={'Remove '+name(k)} onClick={()=>remove(k)}><Icon id="close"/></button>
    </div>)}
    <p className="hint">The three example products support configuration checks. Other matches use product or vendor names. No devices are scanned.</p>
  </Panel>;
}

function Activity({open}){
  const [mode,select]=useState('known');
  const [focus,setFocus]=useState(null);
  const bins=(mode==='known'?data.summary.kev:data.summary.cves).bins;
  const days=bins.map(b=>b.date),counts=bins.map(b=>b.indices.length);
  const total=counts.reduce((a,b)=>a+b,0), max=Math.max(1,...counts);
  const result=feed(mode);
  const time=mode==='known'?'CISA calendar days · latest day partial':'24h periods ending '+data.summary.cves.end.slice(11,16)+' UTC';
  return <section className="rail activity">
    <div className="between"><h3><Icon id="graph" size={19}/>Global activity</h3>
      <div className="toggle">{[['known','KEV'],['cves','CVEs']].map(([v,t])=><button key={v} onClick={()=>{select(v);setFocus(null)}} aria-pressed={mode===v}>{t}</button>)}</div>
    </div>
    <div className="number">{fmt(focus===null?total:counts[focus])}<span>{focus!==null?date(days[focus])+' · ':''}{mode==='known'?'new CISA KEV listings':'CVEs published by NVD'}</span></div>
    <div className="chart" onMouseLeave={()=>setFocus(null)}>
      {days.map((d,i)=><button key={d} aria-label={date(d)+', '+counts[i]+(counts[i]===1?' record':' records')} onMouseEnter={()=>setFocus(i)} onFocus={()=>setFocus(i)} onBlur={()=>setFocus(null)} onClick={()=>open(feed(mode,i))}>
        <span style={{height:Math.max(2,counts[i]/max*65)}} className={counts[i]?'':'zero'}></span><small>{Number(d.slice(-2))}</small>
      </button>)}
    </div>
    <p className="chartnote">{time}</p><button className="textlink" onClick={()=>open(result)}>{date(days[0])} – {date(days[6])} · View records <Icon id="arrow" size={15}/></button>
  </section>;
}

function Task({x,expanded,toggle,review}){
  const [copied,setCopy]=useState('');
  const [fallback,manual]=useState(false);
  const tier=x.reviewed?3:x.level;
  const ticket=[x.title+' · '+x.id,labels[x.level]+' · '+x.config,x.change+' · '+date(x.date),x.why,x.next,...x.source.map(s=>s.join(' — '))].join('\n');
  async function copy(){
    try{await navigator.clipboard.writeText(ticket);setCopy('Copied');setTimeout(()=>setCopy(''),2200)}catch{manual(true)}
  }
  return <article className={'task t'+tier+(expanded?' expanded':'')}>
    <button className="taskhead" onClick={toggle} aria-expanded={expanded}>
      <span className={'tag c'+tier}><Icon id={['alert','search','calendar','check'][tier]} size={14}/>{labels[tier]}</span>
      <span className="taskname"><strong>{x.title}</strong><span className="id">{x.id}</span></span>
      <span className="change">{x.change}</span>
      <span className="taskdate">{date(x.date)}</span><span className="chev"><Icon id="down" size={19}/></span>
    </button>
    {expanded&&<div className="detail">
      <div className="facts">
        <span><Icon id="stack" size={15}/>{x.config}</span>
        {x.due&&<span><Icon id="calendar" size={15}/>CISA due {date(x.due)}</span>}
        {x.score!=null&&x.version&&<span>CVSS v{x.version} · {x.score.toFixed(1)}</span>}
      </div>
      {x.context&&<p>{x.context}</p>}
      <dl><dt>Why it matched</dt><dd>{x.why}</dd><dt>Next step</dt><dd>{x.next}</dd></dl>
      <div className="sources">{x.source.map(([label,url],n)=><Link key={n} url={url}>{label}</Link>)}</div>
      <div className="actions">
        <button className="secondary" onClick={copy}><Icon id={copied?'check':'copy'}/>{copied||'Copy ticket brief'}</button>
        <button className="review" onClick={review}><Icon id={x.reviewed?'undo':'done'}/>{x.reviewed?'Reopen':'Mark reviewed'}</button>
      </div>
      {fallback&&<textarea aria-label="Ticket brief" onFocus={e=>e.target.select()} readOnly value={ticket}/>}
    </div>}
  </article>;
}
export function Today({picks,demo,days,range,work,edit,review,reviewed,open}){
  const [tab,setTab]=useState(-1),[expanded,choose]=useState(undefined);
  const [limit,more]=useState(4);
  const keys=Object.keys(picks);
  const {list,exclusions}=work;
  const [selected,select]=useState(null);
  const [peek,show]=useState(null);
  // Upcoming deadlines still apply when the queue only shows changes today.
  const coverage=useMemo(()=>queue(picks,90,reviewed),[picks,reviewed]);
  const queueRef=useRef(null);
  const filter=t=>list.filter(x=>(!selected||x.keys.includes(selected))&&(t===3?x.reviewed:!x.reviewed&&(t===-1||x.level===t)));
  const rows=filter(tab), active=expanded===undefined?rows[0]?.token:expanded;
  const compact=rows.length<=4&&!rows.some(row=>row.token===active);
  function changePeriod(n){range(n);select(null);switchTo(-1)}
  const widen=keys.length>0&&!selected&&tab===-1&&!list.length&&days<7;
  function switchTo(i){setTab(i);choose(undefined);more(4)}
  function jump(i){
    select(null);switchTo(i);
    queueRef.current.scrollIntoView({block:'start'});
  }
  return <div className="today">
    <Overview {...{picks,demo,work,open,jump,days}}/>
    <StackBar {...{picks,work,demo,days,edit,selected}} range={changePeriod} apply={(key,i)=>{
      select(selected===key?null:key);switchTo(selected===key?-1:i);
    }}/>
    <div className={'layout'+(compact?' compact':'')}>
      <section className="queue" ref={queueRef}>
        <div className="queueheading"><h2>What changed for my stack?</h2>
        <span>{days===1?date(data.today):date(daysBack(days-1))+' – '+date(data.today)}</span></div>
        <div className="filters" aria-label="Filter matches">
          {['Open',...labels].map((label,i)=>{const t=i-1;return <button key={label} onClick={()=>switchTo(t)} aria-pressed={tab===t} className={'c'+t}>
            {t>=0&&t<3&&<i className="dot"/>}{label}<span>{filter(t).length}</span>
          </button>})}
        </div>
        {selected&&<button className="clearfilter" onClick={()=>{select(null);switchTo(-1)}}>{name(selected)} <Icon id="close" size={13}/></button>}
        {rows.slice(0,limit).map(x=><Task key={x.token} x={x} expanded={active===x.token} toggle={()=>choose(active===x.token?null:x.token)} review={()=>{
          review(x);choose(undefined);if(rows.length===1&&tab!==-1)switchTo(-1);
        }}/>)}
        {rows.length>limit&&<button className="jump" onClick={()=>more(limit+12)}>Show more ({rows.length-limit} left) <Icon id="down" size={14}/></button>}
        {!rows.length&&<Empty title={!keys.length?'Choose the products you manage':selected?'No items here for '+name(selected):tab===3?'No reviewed items in this period':tab!==-1?'No items at this priority':list.length?'All matches reviewed':'No matches in this period'}>
          <p>{!keys.length?'Start with a preset or add products from the catalog.':tab===3?'Use Mark reviewed to keep a record of your decisions.':widen?'Check earlier reports for your selected products.':'Coverage depends on the products, sources and dates selected.'}</p>
          <button className="secondary" onClick={selected?()=>{switchTo(-1);select(null)}:tab!==-1?()=>switchTo(-1):list.length?()=>switchTo(3):widen?()=>changePeriod(7):edit}>{selected?'View all products':tab!==-1?'View open items':list.length?'View reviewed':widen?'See last 7 days':'Choose products'}</button>
        </Empty>}
        {exclusions.filter(x=>!selected||selected===x.key).map(x=><p className="note" key={x.id}><Icon id="info"/>{x.id} · {x.reason}</p>)}
        <details className="explain"><summary>How matches and priorities work</summary>
          <p>Dates refer to KEV additions, NVD publication or first reporting. We compare known exploitation with the selected deployment for the three example advisories. Other product and vendor matches require verification. Plan covers recent critical CVEs without known exploitation in this snapshot.</p>
          <p>Incident and KEV matching covers up to 90 days. Critical CVEs cover 14 days. The CISA due date is a federal reference. Marking an item reviewed records your decision locally without claiming a fix.</p>
        </details>
      </section>
      <BreachTrend open={open}/>
      <aside><Deadlines work={coverage} show={show} open={open}/><News show={show} work={coverage} open={open}/></aside>
    </div>
    <Week open={open}><Activity open={open}/></Week>
    {peek&&<QuickLook record={peek} work={coverage} close={()=>show(null)}/>}
  </div>;
}
