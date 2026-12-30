import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import {generateKeyPair,exportJWK,createLocalJWKSet,SignJWT} from 'jose';
import {configuration,makeGateway} from './gateway.mjs';
const issuer='https://test-tenant.au.auth0.com/', resource='https://unit-test.example/mcp', client='test_client_id', sub='auth0|owner_test';
const config={resource,issuer,client,sub,port:10000,innerPort:10001};
const run=(server)=>new Promise(resolve=>server.listen(0,'127.0.0.1',()=>resolve(server.address().port)));
const close=(server)=>new Promise(resolve=>server.close(resolve));
test('configuration fails closed if no owner, client, HTTPS issuer or resource',()=>{
  const env={MCP_RESOURCE_URL:resource,AUTH0_ISSUER:issuer,AUTH0_CLIENT_ID:client,AUTH0_OWNER_SUB:sub};
  assert.equal(configuration(env).sub,sub);
  for(const x of [{AUTH0_OWNER_SUB:''},{AUTH0_CLIENT_ID:''},{AUTH0_ISSUER:'http://test-tenant.au.auth0.com/'},{MCP_RESOURCE_URL:'https://unit-test.example/'},{PORT:'10001'}]) assert.throws(()=>configuration({...env,...x}));
});
test('every MCP operation requires a signed, scoped token for the precise owner and client; only permitted headers reach backend',async()=>{
  const {privateKey,publicKey}=await generateKeyPair('RS256');
  const pub=await exportJWK(publicKey);pub.kid='test';pub.alg='RS256';
  const keys=createLocalJWKSet({keys:[pub]});
  let forwarded=[];
  const inner=http.createServer((req,res)=>{forwarded.push({method:req.method,path:req.url,headers:req.headers});req.resume();res.writeHead(200,{'content-type':'application/json','mcp-session-id':'demo'});res.end('{"ok":true}')});
  const innerPort=await run(inner); const gateway=makeGateway({...config,innerPort},{keys});
  const port=await run(gateway);const base='http://127.0.0.1:'+port;
  try{
    const mint=(p={},opts={})=>new SignJWT({client_id:client,scope:'bukku:access',...p}).setProtectedHeader({alg:'RS256',kid:'test',typ:opts.typ||'at+jwt'}).setIssuer(opts.iss||issuer).setAudience(opts.aud||resource).setSubject(opts.sub||sub).setIssuedAt().setExpirationTime(opts.exp||'5m').sign(privateKey);
    const req=(method,token,path='/mcp')=>fetch(base+path,{method,headers:{...(token?{authorization:'Bearer '+token}:{}),accept:'application/json','mcp-session-id':'demo','x-secret-header':'must-not-forward'},...(method==='POST'?{body:'{}'}:{})});
    const m=await fetch(base+'/.well-known/oauth-protected-resource/mcp');assert.equal(m.status,200);assert.equal((await m.json()).resource,resource);
    for(const method of ['GET','POST','DELETE']){const r=await req(method);assert.equal(r.status,401);assert.match(r.headers.get('www-authenticate'),/resource_metadata/);}
    for(const bad of [await mint({}, {aud:'https://other.example/mcp'}),await mint({}, {iss:'https://attacker.au.auth0.com/'}),await mint({}, {exp:1}),await mint({}, {typ:'JWT'})]){
      assert.equal((await req('POST',bad)).status,401);
    }
    for(const bad of [await mint({client_id:'wrong_client'}),await mint({scope:'openid'}),await mint({}, {sub:'auth0|other_user'})]){
      assert.equal((await req('POST',bad)).status,403);
    }
    const good=await mint();
    assert.equal((await req('POST',good,'/sse')).status,404);assert.equal((await req('POST',good,'/mcp?x=1')).status,404);
    assert.equal(forwarded.length,0);
    for(const method of ['GET','POST','DELETE']){const r=await req(method,good);assert.equal(r.status,200);assert.equal(r.headers.get('mcp-session-id'),'demo');}
    assert.equal(forwarded.length,3);
    for(const f of forwarded){assert.equal(f.path,'/mcp');assert.equal(f.headers.authorization,undefined);assert.equal(f.headers['x-secret-header'],undefined);}
  }finally{await close(gateway);await close(inner)}
});

test('pending activation stays fail closed while serving only gateway health and discovery',async()=>{
  const {privateKey,publicKey}=await generateKeyPair('RS256');
  const pub=await exportJWK(publicKey);pub.kid='pending';pub.alg='RS256';
  const keys=createLocalJWKSet({keys:[pub]});
  let forwarded=0;
  const inner=http.createServer((req,res)=>{forwarded++;res.end('{}')});
  const innerPort=await run(inner);
  const gateway=makeGateway({...config,innerPort},{keys,pendingActivation:true});
  const port=await run(gateway);
  const base='http://127.0.0.1:'+port;
  try{
    const mint=(subClaim=sub)=>new SignJWT({client_id:client,scope:'bukku:access'}).setProtectedHeader({alg:'RS256',kid:'pending',typ:'at+jwt'}).setIssuer(issuer).setAudience(resource).setSubject(subClaim).setIssuedAt().setExpirationTime('5m').sign(privateKey);
    const health=await fetch(base+'/health');assert.equal(health.status,200);assert.deepEqual(await health.json(),{status:'ready',backend:'pending_activation'});
    assert.equal((await fetch(base+'/.well-known/oauth-protected-resource/mcp')).status,200);
    assert.equal((await fetch(base+'/sse')).status,404);
    for(const method of ['GET','POST','DELETE']){
      const request=(token)=>fetch(base+'/mcp',{method,headers:token?{authorization:'Bearer '+token}:{},...(method==='POST'?{body:'{}'}:{})});
      assert.equal((await request()).status,401);
      assert.equal((await request('x.y.z')).status,401);
      assert.equal((await request(await mint('auth0|wrong_owner'))).status,403);
      const response=await request(await mint());assert.equal(response.status,503);assert.deepEqual(await response.json(),{error:'backend_pending_activation'});
    }
    assert.equal(forwarded,0);
  }finally{await close(gateway);await close(inner)}
});
