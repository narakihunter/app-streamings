const middleware = (() => {
const headers = {'Cache-Control':'no-store', 'X-Content-Type-Options':'nosniff', 'Referrer-Policy':'no-referrer', 'X-Frame-Options':'DENY', 'Content-Security-Policy':"frame-ancestors 'none'"};
function out(status, text){ return new Response(text, {status, headers}); }
async function sha256(s){return Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',new TextEncoder().encode(s))),b=>b.toString(16).padStart(2,'0')).join('');}
async function onRequest({request, env, next}) {
  const u = new URL(request.url);
  if (!env.DB || !env.APP_PASSWORD) return out(503, 'Serviço indisponível: configuração incompleta.');
  if ((u.pathname === '/menu-servicos.html' || u.pathname === '/menu-servicos') || (u.pathname === '/cadastro.html' || u.pathname === '/cadastro') || (u.pathname === '/login.html' || u.pathname === '/login') || u.pathname === '/auth/login') { const response = await next(); const result = new Response(response.body,response); Object.entries(headers).forEach(([k,v])=>result.headers.set(k,v)); return result; }
  let token = request.headers.get('Cookie')?.split(';').map(x=>x.trim()).find(x=>x.startsWith('__Host-session='))?.slice(15) || '';
  if (!/^[0-9a-f]{64}$/.test(token)) return u.pathname.startsWith('/api/') || u.pathname.startsWith('/auth/') ? out(401,'Não autorizado') : Response.redirect(new URL('/login',u),302);
  try {
    const h = await sha256(token);
    const session = await env.DB.prepare('SELECT expires_at FROM app_sessions WHERE token_hash = ? AND expires_at > ?').bind(h,Date.now()).first();
    if(!session) return u.pathname.startsWith('/api/') || u.pathname.startsWith('/auth/') ? out(401,'Sessão expirada') : Response.redirect(new URL('/login',u),302);
    if (!['GET','HEAD','OPTIONS'].includes(request.method) && request.headers.get('Origin') !== u.origin) return out(403,'Origem inválida');
    const response = await next();
    const result = new Response(response.body,response); Object.entries(headers).forEach(([k,v])=>result.headers.set(k,v)); return result;
  } catch (_) { return out(503,'Serviço indisponível.'); }
}

return {onRequest};
})();

const login = (() => {
const h={'Cache-Control':'no-store','Content-Type':'application/json; charset=utf-8','X-Content-Type-Options':'nosniff'};
function result(status, obj, more={}){return new Response(JSON.stringify(obj),{status,headers:{...h,...more}})}
async function sha(s){return new Uint8Array(await crypto.subtle.digest('SHA-256',new TextEncoder().encode(s)));}
function hex(bytes){return Array.from(bytes,b=>b.toString(16).padStart(2,'0')).join('')}
async function onRequestPost({request,env}){
  if(!env.DB || !env.APP_PASSWORD) return result(503,{error:'Serviço indisponível.'});
  if(request.headers.get('Origin')!==new URL(request.url).origin) return result(403,{error:'Origem inválida.'});
  if(Number(request.headers.get('Content-Length')||0)>4096) return result(413,{error:'Pedido muito grande.'});
  const ip=request.headers.get('CF-Connecting-IP')||'unknown'; const key=hex(await sha(ip)); const now=Date.now();
  try {
    await env.DB.prepare('INSERT INTO login_limits(ip_hash, attempts, reset_at) VALUES (?, 1, ?) ON CONFLICT(ip_hash) DO UPDATE SET attempts=CASE WHEN reset_at < ? THEN 1 ELSE attempts+1 END, reset_at=CASE WHEN reset_at < ? THEN ? ELSE reset_at END').bind(key,now+900000,now,now,now+900000).run();
    const limit=await env.DB.prepare('SELECT attempts FROM login_limits WHERE ip_hash = ?').bind(key).first();
    if(limit.attempts>10) return result(429,{error:'Muitas tentativas. Aguarde 15 minutos.'});
    let payload; try {payload=await request.json()} catch(_){return result(400,{error:'Pedido inválido.'})}
    if(typeof payload.password!=='string'||payload.password.length>1024) return result(400,{error:'Pedido inválido.'});
    let expected=await sha(env.APP_PASSWORD), actual=await sha(payload.password);
    if (!crypto.subtle.timingSafeEqual(expected, actual)) return result(401,{error:'Senha incorreta.'});
    await env.DB.prepare('DELETE FROM login_limits WHERE ip_hash = ?').bind(key).run();
    const token=hex(crypto.getRandomValues(new Uint8Array(32))), hash=hex(await sha(token)), expires=now+7*86400000;
    await env.DB.prepare('INSERT INTO app_sessions(token_hash,expires_at) VALUES (?,?)').bind(hash,expires).run();
    return result(200,{ok:true},{'Set-Cookie':'__Host-session='+token+'; Secure; HttpOnly; Path=/; SameSite=Strict; Max-Age=604800'});
  } catch (_){return result(503,{error:'Não foi possível acessar o serviço.'});}
}

return {onRequestPost};
})();

const logout = (() => {
async function onRequestPost({request,env}) {
 const token=request.headers.get('Cookie')?.split(';').map(x=>x.trim()).find(x=>x.startsWith('__Host-session='))?.slice(15)||'';
 const hash=Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',new TextEncoder().encode(token))),b=>b.toString(16).padStart(2,'0')).join('');
 await env.DB.prepare('DELETE FROM app_sessions WHERE token_hash = ?').bind(hash).run();
 return new Response(null,{status:204,headers:{'Cache-Control':'no-store','Set-Cookie':'__Host-session=; Secure; HttpOnly; Path=/; SameSite=Strict; Max-Age=0'}});
}

return {onRequestPost};
})();

const state = (() => {
const h={'Cache-Control':'no-store','Content-Type':'application/json; charset=utf-8','X-Content-Type-Options':'nosniff'};
function result(status,obj){return new Response(JSON.stringify(obj),{status,headers:h});}
async function onRequestGet({env}) {
 try { const row=await env.DB.prepare('SELECT version, data FROM app_state WHERE id=1').first(); return result(200,row?{version:row.version,data:JSON.parse(row.data)}:{version:0,data:null}); }
 catch(_){return result(503,{error:'Falha ao carregar os dados.'});}
}
async function onRequestPut({env,request}) {
 if(Number(request.headers.get('Content-Length')||0)>1500000)return result(413,{error:'Dados grandes demais.'});
 try {
  const text=await request.text(); if(new TextEncoder().encode(text).length>1500000)return result(413,{error:'Dados grandes demais.'});
  const v=JSON.parse(text), data=v.data;
  if(!Number.isSafeInteger(v.version)||v.version<0||!data||typeof data!=='object'||!Array.isArray(data.pessoas)||!Array.isArray(data.servicos)||!Array.isArray(data.assin))return result(400,{error:'Dados inválidos.'});
  for(const a of data.assin){if(a&&typeof a==='object'){delete a.pass;delete a.perf;}}
  const json=JSON.stringify(data);
  const r=await env.DB.prepare('INSERT INTO app_state(id,version,data) SELECT 1,1,? WHERE ?=0 ON CONFLICT(id) DO NOTHING').bind(json,v.version).run();
  if(r.meta.changes===1)return result(200,{version:1});
  const u=await env.DB.prepare('UPDATE app_state SET data=?,version=version+1,updated_at=CURRENT_TIMESTAMP WHERE id=1 AND version=?').bind(json,v.version).run();
  if(u.meta.changes!==1)return result(409,{error:'Alterado em outro aparelho.'});
  return result(200,{version:v.version+1});
 } catch(_){return result(503,{error:'Falha ao salvar os dados.'});}
}

return {onRequestGet,onRequestPut};
})();

export default {
  async fetch(request, env) {
    const path = new URL(request.url).pathname;
    const next = async () => {
      if (path === '/auth/login' && request.method === 'POST') return login.onRequestPost({request,env});
      if (path === '/auth/logout' && request.method === 'POST') return logout.onRequestPost({request,env});
      if (path === '/api/state' && request.method === 'GET') return state.onRequestGet({request,env});
      if (path === '/api/state' && request.method === 'PUT') return state.onRequestPut({request,env});
      if (path.startsWith('/api/') || path.startsWith('/auth/')) return new Response('Não encontrado', {status:404});
      return env.ASSETS.fetch(request);
    };
    return middleware.onRequest({request,env,next});
  }
};
