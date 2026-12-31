import assert from "node:assert/strict";
import test from "node:test";
import register, { _contract as C } from "../modelwarden-pi.ts";
import http from "node:http";

const variants = Object.fromEntries(["off", "low", "medium", "high", "xhigh", "max"]
  .map(level => [level,{reasoning_effort:level}]));
const enabled = { id:"new-name", reasoning:true, variants, options:{reasoning_effort:"high"} };
const route = (row) => ({...C.mapModel(row),provider:"modelwarden",api:"openai-completions",baseUrl:"https://example.test/v1"});

test("advertisement is authoritative over a stale capability hint", () => {
  const model = C.mapModel({...enabled, capabilities:{reasoning:false}});
  assert.equal(model.reasoning,true);
  assert.equal(model.thinkingLevelMap.max,"max");
  assert.equal(C.mapModel({...enabled,reasoning:false,capabilities:{reasoning:true}}).reasoning,false);
  assert.equal(C.mapModel({...enabled,reasoning:undefined,capabilities:{reasoning:true}}).reasoning,true);
});

test("refresh rebinds the selected route once and preserves explicit choices", async () => {
  let runs=0;
  for (const previous of [false,true]) for (const preferred of [undefined,"off","max"]) {
    const current=route({...enabled,reasoning:previous,variants:previous?{low:variants.low}:undefined});
    const fresh=route(enabled);
    let level=previous?"low":"off";
    let updates=0;
    const ctx={model:current,modelRegistry:{find:(provider,id)=>{
      assert.equal(provider,current.provider);
      assert.equal(id,current.id);
      return fresh;
    }},isIdle:()=>true};
    const pi={
      getSettings:()=>({modelThinkingLevels:preferred?{"modelwarden/new-name":preferred}:{}}),
      getThinkingLevel:()=>level,
      setModel:async next=>{ updates++;ctx.model=next; level=preferred??"off";return true; },
      setThinkingLevel:next=>{level=next}
    };
    const catalog=C.mapCatalog({data:[enabled]});
    await C.rebindSelectedModel(pi,ctx,catalog.defaults);
    await C.rebindSelectedModel(pi,ctx,catalog.defaults);
    assert.equal(ctx.model.thinkingLevelMap.max,"max");
    assert.equal(updates,1);
    assert.equal(level,previous?"low":preferred??"high");
    runs++;
  }
  assert.equal(runs,6);
});

test("refresh updates an image-only capability change without resetting the chosen effort", async()=>{
  for (const id of ["camera","portable-alias"]) {
    for (const before of [undefined, false, true]) {
      for (const after of [undefined, false, true]) {
        const row = value => ({...enabled,id,capabilities:{input:{text:true,image:value}}});
        const next = route(row(after));
        const ctx = {model:route(row(before)), isIdle:()=>true, modelRegistry:{find:()=>next}};
        let level = "max";
        let changes = 0;
        const pi = {
          getSettings:()=>({}), getThinkingLevel:()=>level, setThinkingLevel:l=>{level=l},
          setModel:async model=>{changes++;ctx.model=model;level="off";return true;}
        };
        const catalog = C.mapCatalog({data:[row(after)]});
        await C.rebindSelectedModel(pi,ctx,catalog.defaults);
        await C.rebindSelectedModel(pi,ctx,catalog.defaults);
        assert.deepEqual(ctx.model.input,after===true?["text","image"]:["text"]);
        assert.equal(changes,Number((before===true)!==(after===true)));
        assert.equal(level,"max");
      }
    }
  }
});

test("refresh cannot switch providers or silently pick a different route",async()=>{
  for (const edge of ["different provider","missing","different id","changed origin","busy","no permission"]) {
    let calls=0;
    const stale=route({...enabled,reasoning:false});
    const fresh=route(enabled);
    if(edge==="different provider")stale.provider="other";
    if(edge==="different id")fresh.id="different";
    if(edge==="changed origin")fresh.baseUrl="https://another.example.test/v1";
    const ctx={model:stale,isIdle:()=>edge!=="busy",modelRegistry:{find:()=>edge==="missing"?undefined:fresh}};
    const pi={getSettings:()=>({}),getThinkingLevel:()=>"off",setModel:async()=>{calls++;return false;},setThinkingLevel:()=>assert.fail("no change expected")};
    await C.rebindSelectedModel(pi,ctx,new Map([[enabled.id,"high"]]));
    assert.equal(calls,edge==="no permission"?1:0, edge);
    assert.equal(ctx.model,stale);
  }
});

test("a forced off value is replaced by the route default only on a real model change",()=>{
  for (const edge of ["switch","resume","explicit off","other","user","default-only"]) {
    let level=edge==="user"?"xhigh":"off";
    const pi={getSettings:()=>edge==="explicit off"?{defaultThinkingLevel:"off"}:{}, getThinkingLevel:()=>level,setThinkingLevel:v=>{level=v}};
    const next=route(edge==="default-only"?{...enabled,variants:{default:{}}}:enabled);
    if(edge==="other")next.provider="other";
    C.applyRouteDefault(pi, next, {reasoning:false},edge==="resume"?"restore":"set",new Map([[enabled.id,"high"]]));
    assert.equal(level,edge==="switch"?"high":edge==="user"?"xhigh":"off",edge);
  }
  assert.equal(C.mapCatalog({data:[{...enabled,options:undefined}],models:[{slug:enabled.id,default_reasoning_level:"xhigh"}]}).defaults.get(enabled.id),"xhigh");
  assert.equal(C.mapCatalog({data:[{...enabled,options:{reasoning_effort:"invalid"}}]}).defaults.size,0);
});

test("the registered refresh publishes an array, updates the active session and retains a good snapshot on failure", async (t) => {
  const saved = new Map(["MODELWARDEN_BASE_URL", "PI_OFFLINE", "MODELWARDEN_API_KEY", "MODELWARDEN_CLIENT_KEY_HELPER"]
    .map(name => [name, process.env[name]]));
  const stale = {...enabled,reasoning:false,variants:undefined};
  let catalog = {data:[stale]};
  const server = http.createServer((request,response) => {
    response.writeHead(request.url === "/v1/models" ? 200 : 404, {"Content-Type":"application/json"});
    response.end(JSON.stringify(catalog));
  });
  t.after(() => {
    server.close();
    for (const [name,value] of saved) {
      if (value === undefined) delete process.env[name];
      else process.env[name]=value;
    }
  });
  await new Promise(resolve=>server.listen(0,"127.0.0.1",resolve));
  for (const name of saved.keys()) delete process.env[name];
  const base="http://127.0.0.1:"+server.address().port+"/v1";
  process.env.MODELWARDEN_BASE_URL=base;
  const commands = new Map();
  const notices = [];
  let registered, published, current, cached;
  let level="off";
  let updates=0;
  const pi = {
    on(){},registerCommand(name,spec){commands.set(name,spec);},
    registerProvider(name,spec){assert.equal(name,"modelwarden");registered=spec;},
    getSettings:()=>({}),getThinkingLevel:()=>level,setThinkingLevel:value=>{level=value;},
    setModel:async model=>{current=model;updates++;return true;}
  };
  await register(pi);
  const wrap=model=>({...model,api:registered.api,baseUrl:base,provider:"modelwarden"});
  current=wrap(registered.models[0]);
  assert.equal(current.reasoning,false);
  const ctx={
    isIdle:()=>true,get model(){return current;},
    ui:{notify:(text,kind)=>notices.push(kind)},
    modelRegistry:{
      async refresh(options) {
        const fresh=await registered.refreshModels({...options,stored:published,
          publish:async payload=>{published=payload.persist;return true;}});
        assert.ok(Array.isArray(fresh));
        cached=wrap(fresh[0]);
        return {errors:new Map(),aborted:false};
      },
      find:()=>cached
    }
  };
  catalog={data:[enabled]};
  const refresh=commands.get("modelwarden-refresh").handler;
  await refresh("",ctx);
  assert.equal(current.thinkingLevelMap.max,"max");
  assert.equal(published.models[0].thinkingLevelMap.high,"high");
  assert.equal(level,"high");
  const good=published;
  level="max";
  catalog={data:[]};
  await refresh("",ctx);
  assert.equal(published,good);
  assert.equal(level,"max");
  assert.equal(updates,1);
  assert.deepEqual(notices,["info","error"]);
});
