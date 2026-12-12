// Run from the project root with node --import tsx preview/daily/build.mjs
import { build } from 'esbuild';
import { mkdirSync, writeFileSync, readFileSync } from 'node:fs';
import { gzipSync } from 'node:zlib';
import { data } from './snapshot.mjs';

const file = path => readFileSync(path, 'utf8');
const { outputFiles }=await build({
  entryPoints:['preview/daily/standalone.jsx'],bundle:true,write:false,platform:'browser',outdir:'out/daily',
  format:'esm',jsx:'automatic',minify:true,legalComments:'inline',
  alias:{'next/link':'./preview/daily/anchor.jsx'},
  define:{'process.env.NODE_ENV':'"production"','process.env.NEXT_PUBLIC_INTERNET_API':'""'}
});
const script=outputFiles.find(f=>!f.path.endsWith('.css')).text.replace(/<\/script/gi,'<\\/script');
const baseCSS=file('app/globals.css');
const sharedCSS=baseCSS.slice(baseCSS.indexOf('.brand-sweep {'),baseCSS.indexOf('/* The live dot'))+
  baseCSS.slice(baseCSS.indexOf('.hp-radar {'),baseCSS.indexOf('/* How AI shows up: dotted ribbons'));
const inter=readFileSync('out/preview-snapshot/inter.woff2').toString('base64');
const icon = 'data:image/svg+xml;base64,'+readFileSync('public/favicon.svg').toString('base64');
const font = readFileSync('public/fonts/IBMPlexMono-Medium.ttf').toString('base64');
const packed = gzipSync(JSON.stringify(data)).toString('base64');
const html = `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Today · gcdRadar</title><meta name="color-scheme" content="dark"><link rel="icon" href="${icon}">
<style>/* ${file('public/fonts/OFL.txt')} */
@font-face{font-family:Plex;src:url(data:font/ttf;base64,${font}) format('truetype');font-weight:500;font-display:swap}
/* ${file('out/preview-snapshot/inter-license.txt')} */
@font-face{font-family:Inter;src:url(data:font/woff2;base64,${inter}) format('woff2');font-weight:100 900;font-display:swap}
${sharedCSS}
${outputFiles.find(f=>f.path.endsWith('.css'))?.text||''}
${file('preview/daily/style.css')}
${file('preview/daily/radar.css')}
${file('preview/daily/front.css')}
${file('preview/daily/breaches.css')}</style></head>
<body><div id="root"><p class="load">Preparing the security briefing…</p></div>
<script type="application/octet-stream" id="snapshot">${packed}</script><script type="module">${script}</script></body></html>`;
mkdirSync('out/daily',{recursive:true});
writeFileSync('out/daily/index.html',html);
console.log('Generated out/daily/index.html',html.length,'bytes',data.iso,data.records.length,'records',data.products.length,'watch options');
