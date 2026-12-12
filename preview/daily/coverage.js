// Source-specific cohorts. There is deliberately no cross-source sum.
import {series} from './breaches.mjs';
import {data} from './model.js';
const {history,registries}=data.summary;
const us='https://www.idtheftcenter.org/';
const clearinghouse='https://privacyrights.org/resources-tools/reports/2026-midyear-data-breach-report';
export const revised2025=us+'wp-content/uploads/2026/01/2025-ITRC-Annual-Data-Breach-Report.pdf#page=40';
export const globalStudy='https://www.verizon.com/business/resources/T26a/reports/2026-dbir-data-breach-investigations-report.pdf#page=5';

// Compare the original Q3 releases year over year. Later annual releases
// revise earlier counts. Preserve the publication vintage with the value.
const itrc=[
  [2022,1291,'wp-content/uploads/2022/10/20221005_One-Pager_Q3-2022-Data-Breach-Analysis.pdf#page=1'],
  [2023,2116,'wp-content/uploads/2023/10/20231011_Q3-2023-Data-Breach-Analysis.pdf#page=1'],
  [2024,2242,'podcast/weekly-breach-breakdown-latest-data-breach-trends-q3/'],
  [2025,2563,'podcast/weekly-breach-breakdown-q3-2025-data-breach-analysis/'],
  [2026,3064,'podcast/weekly-breach-breakdown-q3-2026-data-breaches/']
].map(([year,count,path])=>({period:'Jan–Sep '+year,label:String(year),count,url:us+path}));
const prc=[
  {label:'2025',period:'Jan–Jun 2025',count:2184,filings:6480,url:clearinghouse},
  {label:'2026',period:'Jan–Jun 2026',count:1969,filings:5429,url:clearinghouse}
];
// Use the published half-year totals. Subtracting Q3 from the September
// releases would build later revisions into just one of the two series.
const midyear=[
  {label:'2025',count:1732,url:us+'wp-content/uploads/2025/07/ITRC-H1-2025-Data-Breach-Analysis.pdf#page=2'},
  {label:'2026',count:1803,url:us+'podcast/weekly-breach-breakdown-itrc-h1-2026-data-breach-report/'}
];

const total=obj=>Object.values(obj).reduce((a,b)=>a+b,0);
function ukSeries(quarterly,cyberOnly,throughQuarter){
  const quarters=registries.uk.quarters;
  const end=quarters.at(-1);
  const last=throughQuarter??end.q;
  const groups=quarterly?quarters.slice(-9).map(row=>[row]):
    Array.from({length:6},(_,i)=>quarters.filter(x=>x.year===end.year+i-5&&x.q<=last));
  return groups.map(group=>{
    const {q,year}=group[0];
    const cyber=group.reduce((n,r)=>n+total(r.cyber),0);
    const other=group.reduce((n,r)=>n+total(r.other),0);
    const breakdown={};
    for(const row of group){
      for(const cat of cyberOnly?['cyber']:['cyber','other']){
        for(const [key,value] of Object.entries(row[cat]))breakdown[key]=(breakdown[key]||0)+value;
      }
    }
    return {period:quarterly?'Q'+q+' '+year:'Jan–'+['Mar','Jun','Sep','Dec'][last-1]+' '+year,
      label:quarterly?'Q'+q+' ’'+String(year).slice(-2):String(year),
      count:cyberOnly?cyber:cyber+other,cyber,other,breakdown};
  });
}

const catalogs={
  itrc:{
    name:'U.S. · ITRC',publisher:'Identity Theft Resource Center',metric:'U.S. data compromises',
    range:'Jan–Sep each year',points:()=>itrc,
    about:'Publicly reported U.S. compromises include breaches, exposures and other disclosures. These figures use each year’s original September cutoff. A single incident can affect multiple organizations.',
    note:'The 2025 Q3 release counted 2,563. The subsequent annual report revised that figure to 2,576. Against that revised baseline, the 2026 increase is 18.9%.'
  },
  prc:{
    name:'U.S. · PRC',publisher:'Privacy Rights Clearinghouse',metric:'U.S. breach events',
    range:'Jan–Jun each year',points:()=>prc,
    about:'PRC groups notifications from state agencies and the U.S. Department of Health and Human Services by event. It assigns an event to the period when it was first reported.',
    note:'The 2026 report covers 20 state agencies plus HHS. The method was unknown for 665 of 1,969 events. The report does not measure AI use.'
  },
  uk:{
    name:'U.K. · ICO',publisher:'Information Commissioner’s Office',metric:'UK breach reports',
    url:'https://cy.ico.org.uk/action-weve-taken/complaints-and-concerns-data-sets/data-security-incident-trends/',
    csv:registries.uk.csv,range:'Jan–Sep each year',interval:'Quarterly',options:['All reports','Cyber only'],
    points:(short,filter)=>ukSeries(short,filter===1),
    about:'Personal data breaches reported to the UK regulator. We count each BI reference once, even when a report describes several types of data or people.',
    note:'Includes cyber and non-cyber incidents. The ICO is reviewing this classification. Changes in reporting can affect comparisons.'
  },
  ca:{
    name:'California · DOJ',publisher:'California Department of Justice',metric:'California notices',
    url:'https://oag.ca.gov/privacy/databreach/list',csv:registries.ca.csv,interval:'Monthly',
    about:'Notices on the California attorney general’s list, by report date. We collapse exact duplicate rows using the organization, breach dates and reporting date.',
    note:'The notice sender can differ from the breached organization. Multiple notices may refer to the same breach.'
  },
  wa:{
    name:'Washington · AG',publisher:'Washington Attorney General',metric:'Washington notices',
    url:'https://data.wa.gov/Consumer-Protection/Data-Breach-Notifications-Affecting-Washington-Res/sb4j-ca4h',csv:registries.wa.csv,interval:'Monthly',
    about:'Notifications affecting Washington residents, counted once per notice ID by the submission date. Calendar periods here can differ from the state’s annual reporting cycle.',
    note:'The same incident may be reported to other regulators or by more than one organization.'
  },
  hibp:{
    name:'Have I Been Pwned',publisher:'Have I Been Pwned',metric:'Verified HIBP breaches',
    url:'https://haveibeenpwned.com/PwnedWebsites',interval:'Monthly',options:['Breach date','Date added'],
    about:'Verified HIBP entries only. Spam lists, stealer logs, malware, fabricated and retired entries are excluded. The breach date is an estimate. Date added is when the record appeared in the catalog.',
    note:'Later disclosures can change historical counts. This catalog has selective coverage and cannot establish the worldwide breach rate.'
  }
};

function makeView(id,meta,short,filter){
  const field=id==='hibp'&&!filter?'occurred':'date';
  const src=id==='hibp'?history:registries[id];
  const points=meta.points?meta.points(short,filter):
    series(src,field,short).map(b=>({...b,count:b.rows.length}));
  const withPrior=!!meta.interval;
  const visible=withPrior?points.slice(1):points;
  const metric=filter&&id==='uk'?'UK cyber reports':filter&&id==='hibp'?'Verified HIBP listings':meta.metric;
  const range=short?visible[0].period+' – '+visible.at(-1).period:meta.range||(visible.at(-1).period.includes(' ')?visible.at(-1).period.split(' ')[0]+' each year':'Full calendar years');
  return {...meta,id,field,short,filter,metric,visible,range,prior:withPrior?points[0]:null};
}
export const sources=Object.entries(catalogs).map(([id,meta])=>makeView(id,meta,false,0));
export const getView=(id,short,filter)=>makeView(id,catalogs[id],short,filter);
export function comparison(now,previous){
  if(!previous)return null;
  const delta=now.count-previous.count;
  const rate=previous.count===0?null:Number((100*delta/previous.count).toFixed(1));
  return {delta,rate};
}

// Match months, never populations. Preserve the publisher's date basis
// for each row, including occurrence date for the HIBP catalog.
function firstHalf(s){
  if(s.id==='itrc')return midyear;
  if(s.id==='prc')return prc;
  if(s.id==='uk')return ukSeries(false,false,2).slice(-2);
  const rows=s.id==='hibp'?history.rows:registries[s.id].rows;
  return ['2025','2026'].map(label=>({
    label,count:rows.filter(r=>r[s.field]>=label+'-01-01'&&r[s.field]<label+'-07-01').length
  }));
}
export const matchedPeriods=sources.map(s=>{
  const [previous,current]=firstHalf(s);
  if(previous.label!=='2025'||current.label!=='2026')throw Error('Check midyear coverage for '+s.id);
  return {id:s.id,name:s.name,metric:s.metric,previous,current,...comparison(current,previous)};
});
