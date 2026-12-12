import {SITE} from '../../lib/site';
const origin=location.protocol==='file:'?SITE.origin:'http://127.0.0.1:5251';
export const site=path=>origin+path;
