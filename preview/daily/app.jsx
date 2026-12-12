import {useEffect,useState} from 'react';
import {Wordmark} from '../../components/layout/Wordmark';
import {NAV,SITE} from '../../lib/site';
import {Icon,Panel} from './ui';
import {site} from './links';
import {Editor,Today} from './today';
import {Results,Trends,Alerts} from './views';
import {data,example,queue} from './model';


const key='gcdRadar.local.daily.v1';
const defaults={picks:example,demo:true,days:3,reviewed:{},settings:{sync:false,digest:true,urgent:false,time:'07:00'}};
function load(){
  try{
    const saved=JSON.parse(localStorage.getItem(key));
    if(!saved?.picks)return defaults;
    const picks=Object.fromEntries(Object.entries(saved.picks).filter(([id])=>data.products.some(p=>p.key===id)));
    return {...defaults,...saved,picks};
  }catch{return defaults}
}
export default function App(){
  const [drawer,show]=useState(null);
  const [state,set]=useState(load);
  const [editing,edit]=useState(false);

  const [notice,message]=useState(null);
  const [offline,temporary]=useState(false);
  const {picks,demo,days,reviewed,settings}=state;
  const work=queue(picks,days,reviewed);
  function update(patch){
    const next={...state,...patch};
    set(next);
    try{localStorage.setItem(key,JSON.stringify(next))}catch{temporary(true)}
  }
  function review(item){
    update({reviewed:{...reviewed,[item.token]:!item.reviewed}});
    message(item);
  }
  function records(selection){show(selection)}
  useEffect(()=>{
    const handle=()=>{show(null);edit(false)};
    window.addEventListener('hashchange',handle);
    return ()=>window.removeEventListener('hashchange',handle);
  },[]);
  useEffect(()=>{
    if(!notice)return;
    const id=setTimeout(()=>message(null),4500);
    return ()=>clearTimeout(id);
  },[notice]);
  return <>
    <header className="head"><div className="wrap top">
      <Wordmark href="#today" className="brand"/>
      <nav aria-label="Main">{NAV.map(({href,label})=><a key={href} href={site(href)}>{label}</a>)}</nav>
      <div className="righttop"><span>Updated · {data.iso.slice(11,16)} UTC</span>
        <button onClick={()=>show('alerts')}><Icon id="bell" size={15}/>Alerts</button>
      </div>
    </div></header>
    <main className="wrap">
      {offline&&<p className="note">Storage is disabled. Your choices will last until you refresh this page.</p>}
      <Today key={JSON.stringify(picks)} {...{days,work,demo,picks,review,reviewed}} range={days=>update({days})} edit={()=>edit(true)} open={records}/>
      {drawer==='alerts'?<Panel title="Alerts and briefings" sub="Preview only · Nothing will be sent" close={()=>show(null)}>
        <Alerts {...{settings,days,demo}} list={work.list} update={settings=>update({settings})} go={()=>show(null)}/>
      </Panel>:drawer==='ai'?<Panel title="AI and data breaches" sub="Industry studies and reported incidents" close={()=>show(null)}
        footer={<><button className="plain" onClick={()=>show(null)}>Back to Today</button><a href={site('/trends#ai-security')}>Full AI dashboard →</a></>}>
          <Trends/>
      </Panel>:drawer&&<Results selection={drawer} close={()=>show(null)}/>}
    </main>
    <footer className="wrap">
      <div className="footline">
        <div><a href={site('/classic')}>Classic dashboard</a><a href={SITE.github} target="_blank" rel="noreferrer">Code on GitHub</a>
        {['Methodology','Sources','About'].map(t=><a key={t} href={site('/'+t.toLowerCase())} target="_blank" rel="noreferrer">{t}</a>)}</div>
        <div>FAMILY {SITE.family.map(f=><a key={f.name} href={f.url} target="_blank" rel="noreferrer">{f.name}</a>)}</div>
      </div>
      <div>Snapshot · {data.today} · {data.iso.slice(11,16)} UTC &nbsp; / &nbsp; CISA KEV {data.dates.kev.slice(11,16)} · NVD {data.dates.nvd.slice(11,16)} UTC &nbsp; / &nbsp; Local settings · No devices scanned</div>
      <div>This product uses the NVD API but is not endorsed or certified by the NVD.</div>
    </footer>
    {editing&&<Editor picks={picks} save={v=>{update({picks:v,demo:JSON.stringify(v)===JSON.stringify(example)});edit(false)}} close={()=>edit(false)}/>}
    {notice&&<div role="status" className="toast"><Icon id="done"/>{notice.id} {notice.reviewed?'reopened':'reviewed'}<button onClick={()=>{update({reviewed:{...reviewed,[notice.token]:notice.reviewed}});message(null)}}>Undo</button></div>}
  </>;
}
