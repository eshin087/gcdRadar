import {useEffect,useRef} from 'react';
const glyphs={
  calendar:'M5 5h14a2 2 0 0 1 2 2v12a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V7a2 2 0 0 1 2-2M7 3v4m10-4v4M3 10h18',
  bell:'M4 17h16l-2-4V9a6 6 0 0 0-12 0v4zM10 21h4M12 2v1',
  clock:'M12 22a10 10 0 1 0 0-20 10 10 0 1 0 0 20M12 6v6l4 2',
  graph:'M2 13h5l3-9 4 16 3-10 2 3h3',
  search:'M18 10.5a7.5 7.5 0 1 0-15 0 7.5 7.5 0 0 0 15 0M16 16l5 5',
  edit:'M3 7h5m4 0h9M3 17h9m4 0h5M12 7a2 2 0 1 1-4 0 2 2 0 1 1 4 0M16 17a2 2 0 1 1-4 0 2 2 0 1 1 4 0',
  stack:'M2 7l10-5 10 5-10 5zM2 12l10 5 10-5M2 17l10 5 10-5',
  down:'m6 9 6 6 6-6',arrow:'M4 12h16m-6-6 6 6-6 6',close:'M6 6l12 12M18 6 6 18',plus:'M5 12h14M12 5v14',
  check:'m4 12 5 5L20 6',done:'M22 12a10 10 0 1 0-20 0 10 10 0 1 0 20 0M8 12l3 3 5-6',
  copy:'M9 9h12v12H9zM5 15H3V3h12v2',
  desktop:'M3 4h18v13H3zM12 17v4m-4 0h8',
  external:'M14 3h7v7m0-7L10 14m0-9H4v15h15v-6',
  shield:'M12 2l8 3v7c0 5-5 8-8 10-3-2-8-5-8-10V5zM9 12l2 2 4-5',
  alert:'M12 3 2 21h20zM12 9v5m0 3v.1',info:'M22 12a10 10 0 1 0-20 0 10 10 0 1 0 20 0M12 11v5m0-9v.3',
  mail:'M3 5h18v14H3zM3 6l9 7 9-7',undo:'M4 5v6h6M5 10a8 8 0 1 1 1 8',
  bars:'M4 20V9m6 11V4m6 16v-7m5 7H2',
  book:'M12 6C10 3 6 3 2 4v15c4-1 8-1 10 2 2-3 6-3 10-2V4c-4-1-8-1-10 2Zm0 0v15'
};
export function Icon({id,size=17}){
  return <svg aria-hidden="true" viewBox="0 0 24 24" width={size} height={size} stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" fill="none"><path d={glyphs[id]}/></svg>;
}
export function ProductIcon({product}){
  if(product==='teamcity')return <span aria-hidden="true" className="logo tc"><b>TC</b></span>;
  if(product==='big-ip')return <span aria-hidden="true" className="logo f5">f5</span>;
  if(product==='windows-server')return <span aria-hidden="true" className="logo win"><i/><i/><i/><i/></span>;
  return <span className="logo"><Icon id="stack" size={19}/></span>;
}
export function Link({url,children}){
  if(!/^https?:\/\//i.test(url))return null;
  return <a href={url} target="_blank" rel="noopener noreferrer">{children} <Icon id="external" size={13}/></a>;
}
export function Panel({title,sub,children,close,footer}){
  const ref=useRef(null);
  useEffect(()=>{
    const el=ref.current;
    el.showModal();
    el.querySelector('[type=search]')?.focus();
    const overflow=document.body.style.overflow;
    document.body.style.overflow='hidden';
    return ()=>{el.close();document.body.style.overflow=overflow};
  },[]);
  return <dialog ref={ref} aria-label={title} onCancel={close} onClick={e=>{if(e.target===ref.current)close()}}>
    <div className="sheet">
      <div className="panelhead"><div><h2>{title}</h2><p>{sub}</p></div><button className="icon" aria-label="Close" onClick={close}><Icon id="close" size={21}/></button></div>
      <div className="panelbody">{children}</div>{footer&&<div className="panelfoot">{footer}</div>}
    </div>
  </dialog>;
}
export function Search({query,change,placeholder}){
  return <label className="search"><Icon id="search" size={19}/><input type="search" aria-label={placeholder} placeholder={placeholder} value={query} onChange={e=>change(e.target.value)}/></label>;
}
export function Empty({title,children}){
  return <div className="empty"><Icon id="stack" size={29}/><h3>{title}</h3>{children}</div>;
}
