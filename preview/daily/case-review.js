import {data} from './model.js';

// One row per reviewed event. Cite multiple reports on the same incident
// on that row. Publication dates anchor this review, not occurrence dates.
const reports=[
  {
    id:'taipei-dispatch',date:'2026-11-04',name:'Taipei emergency dispatch',roles:['attacker'],
    summary:'Acronis linked the theft of emergency service records to an operator using AI agents. We count the dispatch disclosure once across affected districts.',
    sources:[['Acronis','https://www.acronis.com/en/tru/posts/bossai-inside-the-ai-attack-mesh-that-targeted-taiwans-emergency-services/'],
      ['The Hacker News','https://thehackernews.com/2026/11/taiwan-based-hacker-used-bossai-ai.html']]
  },
  {
    id:'chainalysis',date:'2026-10-30',name:'Chainalysis',roles:['attacker'],
    summary:'Chainalysis described an intruder using agentic techniques to access its systems. The company later confirmed exposure of customer data.',
    sources:[['Chainalysis','https://www.chainalysis.com/blog/security-incident-october-30/']]
  },
  {
    id:'sysdig-database',date:'2026-05-26',name:'Database theft investigated by Sysdig',roles:['attacker'],
    summary:'Sysdig researchers attributed part of a documented database theft to an attacker operating a language model agent. The victim was unnamed.',
    sources:[['Sysdig','https://www.sysdig.com/blog/ai-agent-at-the-wheel-how-an-attacker-used-llms-to-move-from-a-cve-to-an-internal-database-in-4-pivots']]
  },
  {
    id:'together-ai',date:'2026-11-21',name:'Together AI',roles:['app'],
    summary:'Together AI reported that an unauthorized party downloaded stored samples of customer prompts. The disclosure does not establish attacker use of AI.',
    sources:[['Together AI','https://www.together.ai/blog/security-event-prompt-leakage-for-requests-in-june-and-july-of-2026']]
  },
  {
    id:'fireworks-notion',date:'2026-11-12',name:'Fireworks AI and Notion',roles:['app'],
    summary:'Notion confirmed that affected vendor data included Notion AI chat transcripts. The vendor and customer advisories describe the same exposure.',
    sources:[['Notion','https://www.notion.com/en-us/security/advisories/security-incident-involving-a-third-party-ai-vendor'],
      ['Fireworks AI','https://fireworks.ai/security-bulletins']]
  }
];
// Reuse reviewed HIBP cases by identifier. Never match by organization name
// alone or add these cases to a registry's count.
const catalogCases=data.summary.history.rows.filter(b=>b.ai && b.date.startsWith('2026-')).map(b=>{
  const sources=[['Have I Been Pwned','https://haveibeenpwned.com/Breach/'+encodeURIComponent(b.id)]];
  if(b.ai.source)sources.unshift(['Company disclosure',b.ai.source]);
  return {id:b.id,date:b.date,name:b.name,roles:['attacker','app'].filter(role=>b.ai[role]),catalog:true,
    summary:[b.ai.attacker,b.ai.app,b.ai.caveat].filter(Boolean).join(' '),sources};
});
export const reviewedCases=[...reports,...catalogCases].sort((a,b)=>b.date.localeCompare(a.date));
export const caseGroups=[
  {key:'attacker',label:'Attackers used AI',note:'An affected company or investigator attributed part of the intrusion or theft to AI use.'},
  {key:'app',label:'AI app data exposed',note:'The exposed information included AI prompts, generated content or private chats. This alone tells us nothing about attacker AI use.'}
].map(g=>({...g,rows:reviewedCases.filter(item=>item.roles.includes(g.key))}));
