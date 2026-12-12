// Loopback only. Never serve the source tree or raw data.
import {createServer} from 'node:http';
import {readFile} from 'node:fs/promises';
const page=new URL('../../out/daily/index.html',import.meta.url);
createServer(async (request,response)=>{
  if(!['GET','HEAD'].includes(request.method)||!['/','/index.html'].includes(request.url.split('?')[0])){
    response.writeHead(404).end();return;
  }
  try{
    const body=await readFile(page);
    response.writeHead(200,{'Content-Type':'text/html; charset=utf-8','Cache-Control':'no-store',
      'Content-Length':body.length,'X-Content-Type-Options':'nosniff','Referrer-Policy':'no-referrer'});
    response.end(body);
  }catch{
    response.writeHead(503).end('Preview build unavailable.');
  }
}).listen(5248,'127.0.0.1',()=>console.log('gcdRadar preview at http://127.0.0.1:5248/'));
