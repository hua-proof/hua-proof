#!/usr/bin/env node
// Universal bridge: lets any language use the complete library through a local child process.
// Protocol: one JSON object per line on stdin/stdout (see BRIDGE.md). No network, no files of its own.
// Private keys never leave this process: the host only ever holds opaque references to them.
import {KeyObject} from 'node:crypto';
import * as library from '../src/index.mjs';

const PROTOCOL='hua-proof-bridge-v1', MAX_LINE=96*1024*1024, MAX_REFS=100_000;
const exported=new Map(Object.entries(library).filter(([,v])=>typeof v==='function'));
const constructible=new Map([['IdentityStore',library.IdentityStore]]);
const forbidden=new Set(['constructor','__proto__','prototype','then']);
const objects=new Map(), invocable=new Set();
let nextRef=1, nextCallback=1;
const pendingCallbacks=new Map(), inFlight=new Set();

// Writing an answer never throws: a value that cannot be serialized becomes an error answer for the same request.
function write(message) {
  let line;
  try {line=JSON.stringify(message);}
  catch {line=JSON.stringify({id:requestId(message?.id)?message.id:null,error:{message:'result cannot be serialized'}});}
  process.stdout.write(line+'\n');
}
// A request is named by a whole number or a short text, nothing else: the name is copied into the answer.
const requestId=id=>id===null||Number.isSafeInteger(id)||(typeof id==='string'&&id.length<=128);
// Only the message of an error leaves the bridge, on one line, without anything that looks like a path of this machine
// (a path names folders and the account the server runs under).
function publicMessage(error) {
  const text=String(error?.message??error).split(/\r?\n/,1)[0].slice(0,300);
  return text.replace(/(?:[A-Za-z]:[\\/]|\\\\|\/)[^\s'"`,;:)]*(?:[\\/][^\s'"`,;:)]*)+/g,'<path>');
}
function remember(value,canInvoke=false) {
  if(objects.size>=MAX_REFS) throw new Error('too many live references; release unused ones');
  const ref='r'+(nextRef++); objects.set(ref,value);
  if(canInvoke) invocable.add(ref);
  return {$ref:ref};
}
function isPlain(value) {const p=Object.getPrototypeOf(value);return p===Object.prototype||p===null;}

// host -> library
// Values are nested 64 deep at most: the bound is counted, not left to the size of the stack.
function decode(value,depth=0) {
  if(depth>64) throw new TypeError('value nested too deeply');
  if(value===null||typeof value!=='object') return value;
  if(Array.isArray(value)) return value.map(v=>decode(v,depth+1));
  if(!isPlain(value)) throw new TypeError('invalid value');
  const keys=Object.keys(value);
  if(keys.length===1&&keys[0]==='$bytes') {
    if(typeof value.$bytes!=='string'||!/^[A-Za-z0-9_-]*$/.test(value.$bytes)) throw new TypeError('invalid $bytes');
    return Buffer.from(value.$bytes,'base64url');
  }
  if(keys.length===1&&keys[0]==='$ref') {
    if(!objects.has(value.$ref)) throw new TypeError('unknown reference');
    return objects.get(value.$ref);
  }
  if(keys.length===1&&keys[0]==='$callback') {
    const name=value.$callback;
    if(typeof name!=='string'||!/^[A-Za-z0-9_.:-]{1,128}$/.test(name)) throw new TypeError('invalid callback name');
    return (...args)=>{
      const answer=new Promise((resolve,reject)=>{
        const id=nextCallback++;
        pendingCallbacks.set(id,{resolve,reject});
        write({callback:id,name,args:args.map(encode)});
      });
      // The library may have stopped waiting for this answer (a callback given where none was expected): a refusal
      // from the host must then go nowhere, not end the process.
      answer.catch(()=>{});
      return answer;
    };
  }
  const out={};
  for(const k of keys) {if(forbidden.has(k)) throw new TypeError('invalid key');out[k]=decode(value[k],depth+1);}
  return out;
}
// library -> host
function encode(value) {
  if(value===undefined) return null;
  if(value===null||typeof value!=='object') {
    if(typeof value==='bigint'||typeof value==='symbol') throw new TypeError('unsupported value');
    if(typeof value==='function') return remember(value);
    return value;
  }
  if(value instanceof Uint8Array) return {$bytes:Buffer.from(value).toString('base64url')};
  // A key is never serialized, private or public, and offers no method to the host (no export in clear).
  if(value instanceof KeyObject) return remember(value,false);
  if(Array.isArray(value)) return value.map(encode);
  if(value instanceof library.IdentityStore) return remember(value,true);
  if(!isPlain(value)) return remember(value,false);
  // Verifiers and vaults are plain objects of functions: one reference whose methods may be invoked.
  if(Object.values(value).some(v=>typeof v==='function')) return remember(value,true);
  const out={};
  for(const [k,v] of Object.entries(value)) out[k]=encode(v);
  return out;
}
function target(message) {
  if(typeof message.call==='string') {
    const fn=exported.get(message.call);
    if(!fn) throw new TypeError('unknown function');
    return args=>fn(...args);
  }
  if(typeof message.new==='string') {
    const C=constructible.get(message.new);
    if(!C) throw new TypeError('unknown class');
    return args=>new C(...args);
  }
  if(message.invoke&&typeof message.method==='string') {
    // Exactly {"$ref":…}: with one more key the value would be an ordinary object built by the host, through which any
    // reference could be called as a method.
    const named=message.invoke;
    if(typeof named!=='object'||Array.isArray(named)||!isPlain(named)||Object.keys(named).join()!=='$ref'||typeof named.$ref!=='string'||
      !invocable.has(named.$ref)) throw new TypeError('reference offers no methods');
    const self=objects.get(named.$ref);
    if(forbidden.has(message.method)||message.method.startsWith('#')) throw new TypeError('invalid method');
    // A method is a function the object itself carries, or one that the IdentityStore class defines: nothing inherited.
    const own=Object.hasOwn(self,message.method)||
      (self instanceof library.IdentityStore&&Object.hasOwn(library.IdentityStore.prototype,message.method));
    const fn=own?self[message.method]:undefined;
    if(typeof fn!=='function') throw new TypeError('unknown method');
    return args=>fn.apply(self,args);
  }
  throw new TypeError('invalid request');
}
async function handle(message) {
  if(message.callbackResult!==undefined) {
    const p=pendingCallbacks.get(message.callbackResult);
    if(!p) return;
    pendingCallbacks.delete(message.callbackResult);
    if(message.error!==undefined) p.reject(new Error(String(message.error)));
    else try {p.resolve(decode(message.result));} catch(error) {p.reject(error);}
    return;
  }
  if(!requestId(message.id??null)) {write({id:null,error:{message:'invalid request id'}});return;}
  const id=message.id;
  try {
    if(message.release!==undefined) {
      for(const r of [].concat(message.release)) {objects.delete(r);invocable.delete(r);}
      write({id,result:null});return;
    }
    const run=target(message);
    if(message.args!==undefined&&!Array.isArray(message.args)) throw new TypeError('arguments must be a list');
    const args=message.args?decode(message.args):[];
    const result=await run(args);
    // A new IdentityStore is the only constructed object; it is invocable.
    write({id,result:message.new?remember(result,true):encode(result)});
  } catch(error) {
    // Only the message: no stack traces, no internal paths.
    write({id,error:{message:publicMessage(error)}});
  }
}
// Whatever escapes a request is answered as an error; it never ends the bridge and the stores it holds.
process.on('unhandledRejection',()=>write({id:null,error:{message:'internal error'}}));
write({ready:PROTOCOL,functions:[...exported.keys()].sort(),classes:[...constructible.keys()]});
function receive(line) {
  if(!line.trim()) return;
  let message;
  try {message=JSON.parse(line);} catch {write({id:null,error:{message:'invalid JSON'}});return;}
  if(!message||typeof message!=='object'||Array.isArray(message)) {write({id:null,error:{message:'invalid request'}});return;}
  const done=handle(message).catch(()=>write({id:null,error:{message:'internal error'}}));
  inFlight.add(done);done.finally(()=>inFlight.delete(done));
}
// Lines are cut here, counting bytes as they arrive: a line beyond the bound is dropped while it is read, never held
// whole in memory first.
let parts=[], size=0, dropping=false;
process.stdin.on('data',chunk=>{
  for(let start=0;start<chunk.length;) {
    const end=chunk.indexOf(10,start), piece=chunk.subarray(start,end<0?chunk.length:end);
    if(!dropping) {
      size+=piece.length;
      if(size>MAX_LINE) {dropping=true;parts=[];} else if(piece.length) parts.push(piece);
    }
    if(end<0) break;
    if(dropping) write({id:null,error:{message:'message too large'}});
    else receive(Buffer.concat(parts).toString('utf8'));
    parts=[];size=0;dropping=false;start=end+1;
  }
});
process.stdin.on('end',async ()=>{
  if(dropping) write({id:null,error:{message:'message too large'}});
  else if(size) receive(Buffer.concat(parts).toString('utf8'));
  // The host will never answer a callback again: the requests that wait for one end with an error instead of hanging.
  for(const [id,p] of pendingCallbacks) {pendingCallbacks.delete(id);p.reject(new Error('bridge input closed before the callback was answered'));}
  // Answer every request already received before leaving.
  while(inFlight.size) await Promise.allSettled([...inFlight]);
  for(const o of objects.values()) if(o instanceof library.IdentityStore) {try {o.close();} catch {/* already closed */}}
  process.stdout.write('',()=>process.exit(0));
});
