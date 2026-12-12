import {SITE} from '../../lib/site';
const origin=location.protocol==='file:'?SITE.origin:location.port==='5248'&&location.hostname==='127.0.0.1'?'http://127.0.0.1:5251':'';
export const site=path=>origin+path;
