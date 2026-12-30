import http from 'node:http';
import net from 'node:net';
import {spawn} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {resolve} from 'node:path';
import {createRemoteJWKSet,jwtVerify} from 'jose';

const scope='bukku:access';
export const activationPlaceholder='PENDING_SECURE_ACTIVATION';
const resourceMeta='/.well-known/oauth-protected-resource/mcp';
const METHODS=new Set(['GET','POST','DELETE']);
const headersToProxy=['accept','content-type','content-length','mcp-session-id','mcp-protocol-version','last-event-id','mcp-method','mcp-name'];
const headersToReturn=['content-type','mcp-session-id','mcp-protocol-version','retry-after'];
const validPort=x=>Number.isInteger(x)&&x>=1024&&x<=65535;
export function configuration(env=process.env){
  const resource=env.MCP_RESOURCE_URL, issuer=env.AUTH0_ISSUER, client=env.AUTH0_CLIENT_ID, sub=env.AUTH0_OWNER_SUB;
  if(!resource||!issuer||!client||!sub)throw Error('Missing OAuth configuration');
  const u=new URL(resource),i=new URL(issuer);
  if(u.protocol!=='https:'||u.pathname!=='/mcp'||u.search||u.hash||u.username||u.password||u.href!==resource)throw Error('Invalid MCP resource');
  if(i.protocol!=='https:'||i.pathname!=='/'||i.search||i.hash||i.username||i.password||i.href!==issuer||!i.hostname.endsWith('.auth0.com'))throw Error('Invalid Auth0 issuer');
  if(!/^[a-zA-Z0-9_-]{8,128}$/.test(client)||!/^auth0\|[A-Za-z0-9_-]{8,128}$/.test(sub))throw Error('Missing dedicated OAuth client or owner subject');
  const port=Number(env.PORT||10000),innerPort=Number(env.MCP_LOOPBACK_PORT||10001);
  if(!validPort(port)||!validPort(innerPort)||port===innerPort)throw Error('Invalid ports');
  return {resource,issuer,client,sub,port,innerPort};
}
export function makeGateway(c,{keys=createRemoteJWKSet(new URL('.well-known/jwks.json',c.issuer)),ready=async()=>true,pendingActivation=false}={}){
  function json(res,status,body,more={}){res.writeHead(status,{'content-type':'application/json','cache-control':'no-store','x-content-type-options':'nosniff',...more});res.end(JSON.stringify(body))}
  function reject(res,status,error){
    const ch='Bearer resource_metadata="'+new URL(resourceMeta,c.resource).href+'", scope="'+scope+'"'+(error?', error="'+error+'"':'');
    json(res,status,{error:error||'authorization_required'},{'www-authenticate':ch});
  }
  return http.createServer(async(req,res)=>{
    try{
      if(req.url==='/health'&&req.method==='GET'){const ok=await ready();return json(res,ok?200:503,{status:ok?'ready':'not_ready',backend:pendingActivation?'pending_activation':ok?'ready':'not_ready'});}
      if((req.url===resourceMeta||req.url==='/.well-known/oauth-protected-resource')&&req.method==='GET')return json(res,200,{resource:c.resource,authorization_servers:[c.issuer],scopes_supported:[scope],bearer_methods_supported:['header']});
      // No alternate path, unprotected SSE endpoint, query-string auth or web UI.
      if(req.url!=='/mcp')return json(res,404,{error:'not_found'});
      if(!METHODS.has(req.method))return json(res,405,{error:'method_not_allowed'}, {allow:'GET, POST, DELETE'});
      const auth=req.headers.authorization;
      if(typeof auth!=='string'||!/^Bearer [A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(auth)||auth.length>16000)return reject(res,401,'invalid_token');
      let claims;
      try{
        const result=await jwtVerify(auth.slice(7),keys,{issuer:c.issuer,audience:c.resource,algorithms:['RS256'],requiredClaims:['sub','exp','iat','client_id'],typ:'at+jwt',clockTolerance:5,maxTokenAge:'1h'});
        claims=result.payload;
      }catch{return reject(res,401,'invalid_token')}
      if(claims.sub!==c.sub||claims.client_id!==c.client)return reject(res,403,'insufficient_scope');
      if(typeof claims.scope!=='string'||!claims.scope.split(/\s+/).includes(scope))return reject(res,403,'insufficient_scope');
      // Only after verified token, exact owner and exact OAuth client are validated.
      // When intentionally provisioned with a placeholder, no Bukku process or credential is used.
      if(pendingActivation)return json(res,503,{error:'backend_pending_activation'});
      const forward={host:'127.0.0.1:'+c.innerPort};
      for(const name of headersToProxy)if(req.headers[name]!==undefined)forward[name]=req.headers[name];
      const upstream=http.request({host:'127.0.0.1',port:c.innerPort,path:'/mcp',method:req.method,headers:forward,timeout:0},reply=>{
        const h={'cache-control':'no-store','x-content-type-options':'nosniff'};
        for(const name of headersToReturn)if(reply.headers[name]!==undefined)h[name]=reply.headers[name];
        res.writeHead(reply.statusCode||502,h);
        reply.on('error',()=>res.destroy());
        reply.pipe(res);
      });
      upstream.on('error',()=>{if(!res.headersSent)json(res,503,{error:'upstream_unavailable'});else res.destroy()});
      req.on('aborted',()=>upstream.destroy());
      res.on('close',()=>upstream.destroy());
      req.pipe(upstream);
    }catch{if(!res.headersSent)json(res,500,{error:'gateway_error'});else res.destroy()}
  });
}
function loopbackReady(port){
  return new Promise(resolve=>{const sock=net.connect({host:'127.0.0.1',port});let done=false;const end=ok=>{if(done)return;done=true;sock.destroy();resolve(ok)};sock.setTimeout(1000);sock.once('connect',()=>end(true));sock.once('timeout',()=>end(false));sock.once('error',()=>end(false));});
}
async function main(){
  const c=configuration();
  if(!process.env.BUKKU_API_TOKEN||!process.env.BUKKU_COMPANY_SUBDOMAIN)throw Error('Missing Bukku credentials');
  const pendingActivation=process.env.BUKKU_API_TOKEN===activationPlaceholder;
  let child;
  let stopping=false;
  const server=makeGateway(c,{pendingActivation,ready:pendingActivation?async()=>true:()=>loopbackReady(c.innerPort)});
  if(!pendingActivation){
    const here=fileURLToPath(new URL('.',import.meta.url));
    const bin=resolve(here,'node_modules/.bin/mcp-proxy'),bukku=resolve(here,'node_modules/.bin/bukku-mcp');
    // Internal MCP service listens on loopback only. It receives no external OAuth token.
    child=spawn(bin,['--host','127.0.0.1','--port',String(c.innerPort),'--server','stream','--endpoint','/mcp','--',bukku],{stdio:'ignore',shell:false,env:process.env});
    child.once('error',()=>{if(!stopping){console.error('Internal MCP proxy start failed');process.exit(1)}});
    child.once('exit',()=>{if(!stopping){console.error('Internal MCP proxy stopped');process.exit(1)}});
  }
  const stop=()=>{stopping=true;child?.kill('SIGTERM');server.close(()=>process.exit(0));setTimeout(()=>process.exit(0),8000).unref()};
  process.once('SIGTERM',stop);process.once('SIGINT',stop);
  server.listen(c.port,'0.0.0.0',()=>console.log(pendingActivation?'OAuth gateway listening (backend pending activation)':'OAuth gateway listening (private owner only)'));
}
if(process.argv[1]&&resolve(process.argv[1])===fileURLToPath(import.meta.url))main().catch(()=>{console.error('Gateway configuration invalid; refusing startup');process.exit(1)});
