// Build the original non-home routes in an isolated directory. Nothing in
// the project's app/, public/, data/ or environment files is written here.
import {cpSync,readFileSync,writeFileSync,mkdirSync,existsSync} from 'node:fs';
import {resolve,join} from 'node:path';
import {execFileSync} from 'node:child_process';
const base=resolve('out/site-preview');
const snapshot=resolve('out/preview-snapshot');
const put=(path,body)=>writeFileSync(join(base,path),body);
const copy=(path,to=path)=>cpSync(path,join(base,to),{recursive:true});
mkdirSync(base,{recursive:true});
for(const path of ['app','components','lib','scripts','package.json','tsconfig.json','postcss.config.mjs',
  'public/fonts','public/favicon.svg','public/robots.txt','data/briefings','data/radar.json','collector/config','docs/sources.md'])copy(path);
for(const dir of ['incidents','stats','briefings'])copy(join(snapshot,dir),'data/'+dir);
if(!existsSync(join(snapshot,'sweep.json')))throw new Error('Missing the matching collector run for this snapshot');
copy(join(snapshot,'sweep.json'),'data/runs.json');
copy(join(snapshot,'inter.woff2'),'public/fonts/inter.woff2');
copy(join(snapshot,'inter-license.txt'),'public/fonts/inter-license.txt');
// The preview starts with local fonts to work offline. The original page
// components, including their chart, filter and detail code, are untouched.
const layout=readFileSync('app/layout.tsx','utf8')
  .replace('<html lang="en"','<html lang="en" data-scroll-behavior="smooth"')
  .replace('import { Analytics } from "@vercel/analytics/next";','')
  .replace('<Analytics />','')
  .replace('import { IBM_Plex_Mono, Inter } from "next/font/google";','import localFont from "next/font/local";')
  .replace(/const inter = Inter\([\s\S]*?export const metadata/,[
    'const inter=localFont({src:"../public/fonts/inter.woff2",weight:"100 900",variable:"--font-inter"});',
    'const plexMono=localFont({src:"../public/fonts/IBMPlexMono-Medium.ttf",weight:"500",variable:"--font-plex-mono"});',
    'export const metadata'
  ].join('\n'));
put('app/layout.tsx',layout);
// Go straight to the standalone homepage without fetching it as a Next route.
put('app/Dashboard.tsx','export {};');
const header='components/layout/SiteHeader.tsx';
put(header,readFileSync(header,'utf8').replace('<Wordmark />','<Wordmark href="http://127.0.0.1:5248/" />'));
// Fit the uncropped nine-digit account total in its own column on Trends.
put('app/globals.css',readFileSync('app/globals.css','utf8')+'\n'+readFileSync('preview/daily/counters.css','utf8'));
put('app/page.tsx','import { redirect } from "next/navigation";\nexport default function Home(){redirect("http://127.0.0.1:5248/");}\n');
put('next.config.mjs','export default {devIndicators:false,images:{unoptimized:true},reactStrictMode:true};\n');
const env={...process.env,NEXT_TELEMETRY_DISABLED:'1',NEXT_PUBLIC_SITE_URL:'http://127.0.0.1:5251'};
execFileSync(process.execPath,['--import','tsx','scripts/prebuild.ts'],{cwd:base,env,stdio:'inherit'});
console.log('Original routes prepared in '+base);
