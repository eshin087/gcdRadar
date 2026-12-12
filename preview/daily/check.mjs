// Run against the same compressed snapshot embedded in the local HTML.
import fs from 'node:fs';
import assert from 'node:assert/strict';
const html=fs.readFileSync('out/daily/index.html','utf8');
const block=html.match(/application\/octet-stream[^>]*>([^<]+)/)[1];
globalThis.document={querySelector:()=>({textContent:block,remove(){}})};
const {data,catalog,example,queue,lookup,presets}=await import('./model.js');
const get=(picks,days=3)=>queue(picks,days,{}).list;
assert.deepEqual(get(example).map(x=>x.level),[0,1,1]);
assert.equal(get({...example,teamcity:'cloud'}).length,2);
assert.deepEqual(get({...example,'big-ip':'enabled','windows-server':'iis'}).map(r=>r.level),[0,0,0]);
assert.equal(lookup('Windows Server 2022')[0].key,'windows-server');
assert.equal(lookup('Chrome')[0].key,'chrome');
assert.equal(lookup('Chrome 123.45.6')[0].key,'chrome');
assert.doesNotThrow(()=>lookup('Chrome '+'9'.repeat(2048)+'x'));
assert.equal(catalog.chrome.crits.length,101);
assert.equal(data.cves.filter(c=>c.date==='2026-12-10').length,852);
assert.equal(data.known.filter(r=>r.date>='2026-12-05').length,12);
const {feed,critical,nvdWeek,cisaWeek,lastDay,unpatched,aiReports,breaches}=await import('./signals.js');
assert.equal(cisaWeek.rows.length,12);
assert.equal(cisaWeek.previous,6);
assert.equal(lastDay.rows.length,346);
assert.equal(nvdWeek.rows.length,6762);
assert.equal(nvdWeek.previous,4921);
assert.equal(critical.rows.length,506);
assert.equal(unpatched.rows.length,51);
assert.equal(aiReports('byAI').rows.length,3);
assert.equal(aiReports('onAI').rows.length,1);
assert.equal(breaches.rows.length,5);
assert.equal(breaches.rows.reduce((n,r)=>n+r.accounts,0),277207398);
const {aiLinks,series,verifiedHistory}=await import('./breaches.mjs');
const {history}=data.summary;
assert.equal(history.through,'2026-12-10');
assert.equal(history.rows.length,985);
assert.equal(new Set(history.rows.map(b=>b.id)).size,985);
const annual=series(history,'occurred',false);
assert.deepEqual(annual.slice(1).map(b=>b.rows.length),[52,41,80,51,95]);
assert.deepEqual(series(history,'date',false).slice(-2).map(b=>b.rows.length),[76,118]);
const current=aiLinks(annual.at(-1).rows);
assert.deepEqual(current.attacker.map(b=>b.id),['DoorDash2026']);
assert.deepEqual(current.app.map(b=>b.id),['MyLovelyAI','KomikoAI']);
assert.equal(current.unknown.length,92);
for(const field of ['occurred','date']){
  const months=series(history,field,true);
  const years=series(history,field,false);
  assert.equal(months.at(-1).until,'2026-12-01');
  assert.equal(months.at(-1).period,'Nov 2026');
  const ytd=months.filter(m=>m.from>='2026-01-01').flatMap(m=>m.rows.map(b=>b.id));
  assert.deepEqual(ytd.sort(),years.at(-1).rows.map(b=>b.id).sort());
  for(const b of [...months,...years]){
    const links=aiLinks(b.rows);
    assert.equal(new Set(Object.values(links).flat().map(r=>r.id)).size,b.rows.length);
    assert.ok(links.unknown.every(r=>!r.ai));
    assert.ok(b.rows.every(r=>r[field]>=b.from&&r[field]<b.until));
  }
}
const exampleBreach={name:'example',added:'2025-01-01',breach_date:'2024-12-31'};
const demoHistory=verifiedHistory({breaches:[exampleBreach,exampleBreach],fetched_at:'2026-01-02'},()=>true,'2026-01-03');
assert.equal(demoHistory.rows.length,1);
assert.equal(series(demoHistory,'date',false).at(-1).period,'2025');
assert.equal(series(demoHistory,'occurred',false).at(-2).rows.length,1);
const {sources,matchedPeriods,getView,comparison}=await import('./coverage.js');
const {reviewedCases,caseGroups}=await import('./case-review.js');
assert.equal(sources.length,6);
assert.deepEqual(sources.map(s=>s.visible.at(-1).count),[3064,1969,12365,557,203,95]);
assert.deepEqual(sources[0].visible.map(s=>s.count),[1291,2116,2242,2563,3064]);
assert.deepEqual(comparison(sources[0].visible.at(-1),sources[0].visible.at(-2)),{delta:501,rate:19.5});
assert.equal(comparison({count:1},{count:0}).rate,null);
assert.equal(comparison({count:0},undefined),null);
assert.deepEqual(sources[1].visible.map(b=>b.filings),[6480,5429]);
assert.deepEqual(matchedPeriods.map(s=>[s.id,s.previous.count,s.current.count,s.rate]),[
  ['itrc',1732,1803,4.1],['prc',2184,1969,-9.8],['uk',6313,7761,22.9],
  ['ca',270,273,1.1],['wa',106,102,-3.8],['hibp',26,70,169.2]
]);
assert.equal(data.summary.registries.uk.references,89591);
assert.deepEqual(getView('uk',false,1).visible.slice(-2).map(b=>b.count),[2298,3270]);
for(const s of sources){
  for(const b of s.visible)assert.match(b.url||s.url,/^https:\/\//);
  if(!s.interval)continue;
  const options=s.options?[0,1]:[0];
  for(const mode of options){
    const year=getView(s.id,false,mode).visible.at(-1);
    const months=getView(s.id,true,mode).visible;
    const ytd=months.slice(s.id==='uk'?-3:-11);
    assert.equal(year.count,ytd.reduce((n,p)=>n+p.count,0),s.id);
    if(s.id==='uk'){
      for(const b of [year,...months]){
        assert.equal(Object.values(b.breakdown).reduce((a,v)=>a+v,0),b.count);
        assert.equal(b.count,mode?b.cyber:b.cyber+b.other);
      }
    }else{
      const ids=ytd.flatMap(b=>b.rows.map(r=>r.id));
      assert.equal(new Set(ids).size,year.count);
      assert.deepEqual(ids.sort(),year.rows.map(r=>r.id).sort());
    }
  }
}
assert.equal(new Set(reviewedCases.map(r=>r.id)).size,reviewedCases.length);
assert.deepEqual(caseGroups.map(g=>g.rows.length),[4,5]);
assert.equal(new Set(caseGroups.flatMap(g=>g.rows.map(r=>r.id))).size,reviewedCases.length);
assert.ok(reviewedCases.every(r=>r.sources.length&&r.sources.every(([,url])=>url.startsWith('https://'))&&r.date<=data.today));
assert.equal(reviewedCases.filter(r=>r.id==='fireworks-notion').length,1);
for(const source of ['cves','known']){
  const rows=Array.from({length:7},(_,index)=>feed(source,index).rows).flat();
  assert.equal(rows.length,feed(source).rows.length);
  assert.equal(new Set(rows.map(r=>r.id)).size,rows.length);
}
assert.ok(unpatched.rows.every(r=>r.state==='live'&&r.severity>=3&&r.lane==='patch'));
assert.ok(critical.rows.every(r=>r.score>=9));
assert.ok(aiReports('onAI').rows.every(r=>r.role==='attack_on_ai'&&r.severity>=3));
assert.ok(aiReports('byAI').rows.every(r=>r.role==='ai_enabled_attack'&&r.severity>=3));
assert.equal(data.globe.tour.length,5);
assert.ok(data.news.rows.every(r=>data.records.some(i=>i.slug===r.slug)));
assert.ok(data.news.contacts.length>0);
assert.equal(data.records.filter(x=>x.id==='AIR-2026-2510'&&x.alias==='AIR-2026-2577').length,1);
assert.ok(!data.records.some(x=>x.id==='AIR-2026-2577'));
for(const k of Object.values(presets).flat())assert.ok(catalog[k],k);
let n=0;
for(const p of data.products){
  const rows=get({[p.key]:'unknown'},90);
  assert.equal(rows.length,new Set(rows.map(x=>x.id)).size,p.key);
  assert.ok(rows.every(x=>x.id && x.title),p.key);
  n+=rows.length;
}
console.log('Checked',n,'rows across',data.products.length,'watches. Chrome in 3d',get({chrome:'unknown'}).length,'in 14d',get({chrome:'unknown'},14).length);
