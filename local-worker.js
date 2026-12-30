'use strict';
// Offline metadata analyzer. No fetch, XHR, storage, logs, media, or network requests.
const ENTRY_CAP=500000, BYTE_CAP=512*1024*1024, LINE_CAP=128*1024;
const CATS=['aovivo','radios','restritos','filmes','series','nao_classificado'];
const FOLD=s=>String(s||'').normalize('NFD').replace(/[\u0300-\u036f]/g,'').toLowerCase();
const ADULT=/\b(?:adult[oa]s?|adult|xxx|erotic[oa]s?)\b|\b18\+|\+18\b/;
const RADIO=/\b(?:radio|radios|radio stations?)\b/;
const SERIES=/\b(?:series?|animes?|novelas?|temporadas?|episodios?|tv shows?)\b/;
const FILM=/\b(?:filmes?|movies?|cinema|longas?)\b/;
const LIVE=/\b(?:ao[ -]vivo|aovivo|live|canais?|channels?|tv aberta|televisao|esportes?|sports?|noticias?|news)\b/;
const EPISODE=/\b(?:[st]\s*\d{1,3}\s*e\s*\d{1,4}|\d{1,3}\s*x\s*\d{1,4}|(?:temporada|season)\s*\d{1,3}\s*[-: ]*\s*(?:episodio|episode|ep)\s*\d{1,4})\b/;
const ATTR=/\b(?:tvg-id|tvg-name|tvg-logo|tvg-chno|tvg-type|group-title|radio)\s*=/i;
const ROUTE={live:'aovivo',channel:'aovivo',channels:'aovivo',movie:'filmes',movies:'filmes',series:'series',radio:'radios'};
const PREFIX=new Set(['iptv','stream','streams','api','play']);
function attrs(text,name){
 const m=text.match(new RegExp('(?:^|\\s)'+name+'\\s*=\\s*(?:"([^"]*)"|([^\\s,]+))','i'));
 return m?(m[1]??m[2]??''):'';
}
// 128-bit in-memory fingerprints for bounded deduplication. Not cryptographic;
// values never leave this worker. Counts are estimates (rare hash collisions).
function hash128(s){
 let a=2166136261,b=2246822519,c=3266489917,d=668265263;
 for(let i=0;i<s.length;i++){
  const k=s.charCodeAt(i);
  a=Math.imul(a^k,16777619);
  b=Math.imul(b^k,2246822519);
  c=Math.imul(c^k,3266489917);
  d=Math.imul(d^k,668265263);
 }
 const mix=x=>{x=Math.imul(x^(x>>>16),0x85ebca6b);x=Math.imul(x^(x>>>13),0xc2b2ae35);return (x^(x>>>16))>>>0;};
 return [mix(a)||1,mix(b),mix(c),mix(d)];
}
class Fingerprints {
 constructor(){this.data=new Uint32Array(4096);this.size=0;}
 _place(a,b,c,d){
  const n=this.data.length>>>2,mask=n-1;
  let i=(a&mask)*4;
  while(this.data[i]){
   if(this.data[i]===a&&this.data[i+1]===b&&this.data[i+2]===c&&this.data[i+3]===d)return false;
   i=(i+4)%this.data.length;
  }
  this.data[i]=a;this.data[i+1]=b;this.data[i+2]=c;this.data[i+3]=d;this.size++;return true;
 }
 add(s){
  if((this.size+1)*10>(this.data.length>>>2)*6){
   const prev=this.data;this.data=new Uint32Array(prev.length*2);this.size=0;
   for(let i=0;i<prev.length;i+=4)if(prev[i])this._place(prev[i],prev[i+1],prev[i+2],prev[i+3]);
  }
  return this._place(...hash128(s));
 }
}
function normalizeTitle(text){
 let t=FOLD(text).trim().replace(/\s*[\[(](?:4k|uhd|fhd|hd|sd|1080p|720p|2160p|dublado|legendado|dub|leg)[\])]\s*$/i,'');
 // Preserve years and other title words; remove only explicit trailing versions.
 for(let i=0;i<3;i++)t=t.replace(/(?:\s+|\s*[-|]\s*)(?:4k|uhd|fhd|hd|sd|1080p|720p|2160p|dublado|legendado|dub|leg)$/i,'').trim();
 return t.replace(/[^\p{L}\p{N}]+/gu,' ').trim();
}
function routeOf(u){
 const p=u.pathname.toLowerCase().split('/').filter(Boolean);
 if(!p.length)return null;
 const key=PREFIX.has(p[0])?p[1]:p[0];
 return Object.hasOwn(ROUTE,key)?ROUTE[key]:null;
}
function explicitType(s){
 const t=FOLD(s).trim();
 if(['radio','radios','audio'].includes(t))return 'radios';
 if(['live','channel','tv','television','aovivo','ao vivo'].includes(t))return 'aovivo';
 if(['movie','movies','film','filme','vod'].includes(t))return 'filmes';
 if(['series','serie','episode','episodio','tvshow','tv show'].includes(t))return 'series';
 return null;
}
function classify(meta,u){
 const g=FOLD(meta.group), t=FOLD(meta.title), ep=EPISODE.exec(t), route=routeOf(u), type=explicitType(meta.type);
 const radio=type==='radios'||/^(1|true|yes)$/i.test(meta.radio)||RADIO.test(g)||/^radio\b/.test(t);
 const gl=LIVE.test(g), gf=FILM.test(g), gs=SERIES.test(g);
 if(ADULT.test(g+' '+t))return {cat:'restritos',route,type,ep:null};
 if(route){
  return {cat:route==='aovivo'&&radio?'radios':route,route,type,ep};
 }
 if(type)return {cat:type==='aovivo'&&radio?'radios':type,route,type,ep};
 if(radio&&!gf&&!gs&&!ep)return {cat:'radios',route,type,ep};
 if(ep)return {cat:'series',route,type,ep};
 if(gl&&!gf&&!gs)return {cat:'aovivo',route,type,ep};
 if(gs&&!gf&&!gl)return {cat:'series',route,type,ep};
 if(gf&&!gs&&!gl)return {cat:'filmes',route,type,ep};
 if(meta.chno&&/^\d+(?:\.\d+)?$/.test(meta.chno)&&Number(meta.chno)>0&&!gf&&!gs)return {cat:'aovivo',route,type,ep};
 if(meta.epg&&!gf&&!gs&&!SERIES.test(t)&&!FILM.test(t))return {cat:'aovivo',route,type,ep};
 if((gl?1:0)+(gf?1:0)+(gs?1:0)>1)return {cat:'nao_classificado',route,type,ep};
 if(SERIES.test(t))return {cat:'series',route,type,ep};
 if(FILM.test(t))return {cat:'filmes',route,type,ep};
 if(LIVE.test(t))return {cat:'aovivo',route,type,ep};
 return {cat:'nao_classificado',route,type,ep};
}
class Parser {
 constructor(){
  this.urls=new Fingerprints();this.movies=new Fingerprints();this.series=new Fingerprints();this.tv=new Fingerprints();
  this.pending=null;this.header=false;this.hls=false;
  this.counts=Object.fromEntries(CATS.map(k=>[k,0]));
  this.routes={aovivo:0,radios:0,filmes:0,series:0,sem_indicador:0};
  this.duplicates=0;this.episodes=0;this.ignoredMeta=0;this.ignoredUrl=0;this.longLines=0;this.invalidUtf=0;this.conflicts=0;this.total=0;
 }
 feed(raw){
  if(raw.length>LINE_CAP){this.longLines++;this.pending=null;return;}
  if(raw.includes('\ufffd'))this.invalidUtf++;
  const line=raw.trim();if(!line)return;
  const up=line.toUpperCase();
  if(!this.header){
   if(!up.startsWith('#EXTM3U'))throw new Error('formato_m3u_invalido');
   this.header=true;return;
  }
  if(up.startsWith('#EXT-X-')){
   this.hls=true;
   if(up.startsWith('#EXT-X-STREAM-INF:')||up.startsWith('#EXT-X-I-FRAME-STREAM-INF:')||up.startsWith('#EXT-X-PART:'))this.pending=null;
   return;
  }
  if(up.startsWith('#EXTINF:')){
   let i=0,quoted=false,split=-1;for(;i<line.length;i++){if(line[i]==='"')quoted=!quoted;else if(line[i]===','&&!quoted){split=i;break;}}
   const fields=split<0?line:line.slice(0,split),title=split<0?'':line.slice(split+1);
   const duration=/^#EXTINF:\s*(-?\d+(?:\.\d+)?)/i.exec(fields);
   const id=attrs(fields,'tvg-id').trim().toLowerCase();
   this.pending={title:title||attrs(fields,'tvg-name'),group:attrs(fields,'group-title'),type:attrs(fields,'tvg-type'),
     radio:attrs(fields,'radio'),chno:attrs(fields,'tvg-chno'),epg:!!id&&!['0','-','none','null'].includes(id),
     catalogMeta:ATTR.test(fields)||!!(duration&&Number(duration[1])<0),explicit:ATTR.test(fields)||!!(duration&&Number(duration[1])<=0)};
   return;
  }
  if(up.startsWith('#EXTGRP:')&&this.pending){
   const g=line.slice(8).trim();if(g){this.pending.group=this.pending.group||g;this.pending.explicit=true;this.pending.catalogMeta=true;}return;
  }
  if(line.startsWith('#'))return;
  const meta=this.pending;this.pending=null;
  if(!meta?.explicit||(this.hls&&!meta.catalogMeta)){this.ignoredMeta++;return;}
  let u;try{u=new URL(line);if(!['http:','https:'].includes(u.protocol)||!u.hostname||line.length>16384)throw new Error();u.hash='';}catch{this.ignoredUrl++;return;}
  if(!this.urls.add(u.href)){this.duplicates++;return;}
  this.total++;
  const x=classify(meta,u),cat=x.cat;
  this.counts[cat]++;this.routes[x.route||'sem_indicador']++;
  if(x.route&&x.type&&x.route!==x.type&&!(x.route==='aovivo'&&x.type==='radios'))this.conflicts++;
  if(cat==='series'&&x.ep){
   this.episodes++;const name=normalizeTitle(FOLD(meta.title).slice(0,x.ep.index));if(name)this.series.add(name);
  }
  if(cat==='filmes'){const key=normalizeTitle(meta.title);if(key)this.movies.add(key);}
  if(cat==='aovivo'){const key=normalizeTitle(meta.title);if(key)this.tv.add(key);}
 }
 report(bytes,size,limit){
  return {schema:1,modo:'m3u_local',versao:'6.3.0',contagens:this.counts,total:this.total,duplicatas:this.duplicates,
    titulos_filmes_estimados:this.movies.size,titulos_series_identificados:this.series.size,titulos_tv_estimados:this.tv.size,
    episodios_identificados:this.episodes,rotas:this.routes,conflitos_rota_tipo:this.conflicts,
    ignoradas_sem_metadados:this.ignoredMeta,ignoradas_url_invalida:this.ignoredUrl,linhas_longas:this.longLines,
    linhas_com_codificacao_invalida:this.invalidUtf,manifesto_hls_detectado:this.hls,
    bytes_lidos:bytes,tamanho_arquivo:size,limite_entradas:ENTRY_CAP,limite_bytes:BYTE_CAP,
    parcial:!!limit||this.longLines>0||this.invalidUtf>0,motivo_limite:limit||null};
 }
}
async function analyze(file,notify){
 if(!file||typeof file.slice!=='function'||!Number.isFinite(file.size)||file.size<=0)throw new Error('arquivo_vazio');
 let p=new Parser(),decoder=new TextDecoder('utf-8'),buffer='',bytes=0,limit=null,swallow=false,last=0;
 let capped=file.size>BYTE_CAP;
 const max=Math.min(file.size,BYTE_CAP);
 // Bounded slices instead of reading or retaining the full file.
 for(let offset=0;offset<max;offset+=65536){
  const arr=await file.slice(offset,Math.min(offset+65536,max)).arrayBuffer();
  bytes+=arr.byteLength;
  let chunk=decoder.decode(arr,{stream:true});
  if(swallow){const i=chunk.indexOf('\n');if(i<0)continue;chunk=chunk.slice(i+1);swallow=false;}
  const lines=(buffer+chunk).split('\n');buffer=lines.pop()||'';
  for(const line of lines){
   p.feed(line);
   if(p.total>=ENTRY_CAP){limit='limite_entradas';break;}
  }
  if(limit)break;
  if(buffer.length>LINE_CAP){p.longLines++;p.pending=null;buffer='';swallow=true;}
  const now=Date.now();if(now-last>=250){notify({bytes,total:p.total,size:file.size});last=now;}
 }
 if(!limit){
  if(capped)limit='limite_bytes';
  else if(!swallow){buffer+=decoder.decode();if(buffer)p.feed(buffer);if(p.total>=ENTRY_CAP)limit='limite_entradas';}
 }
 if(!p.header)throw new Error('formato_m3u_invalido');
 if(!p.total&&!limit)throw new Error(p.hls?'manifesto_hls_nao_catalogo':'nenhuma_entrada_valida');
 return p.report(bytes,file.size,limit);
}
const safeErrors=new Set(['arquivo_vazio','formato_m3u_invalido','manifesto_hls_nao_catalogo','nenhuma_entrada_valida']);
self.onmessage=async e=>{
 try{
  const result=await analyze(e.data?.file,data=>self.postMessage({type:'progress',...data}));
  self.postMessage({type:'done',result});
 }catch(err){
  self.postMessage({type:'error',code:safeErrors.has(err?.message)?err.message:'falha_leitura'});
 }
};
