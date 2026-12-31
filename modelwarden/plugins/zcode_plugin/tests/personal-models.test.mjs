// Real SessionStart sync with both generations of ZCode present. Only
// synthetic configuration and a disposable loopback HTTP server are used.
import test from "node:test";
import assert from "node:assert/strict";
import { once } from "node:events";
import { createServer } from "node:http";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { chmod, mkdir, mkdtemp, readFile, rm, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const script = fileURLToPath(new URL("../modelwarden-zcode/hooks/sync-models.mjs", import.meta.url));

async function setup(t, api = "openai-chat-completions") {
  const home = await mkdtemp(join(tmpdir(), "mw-picker-"));
  const dir = join(home, ".zcode", "v2");
  await mkdir(dir, {recursive:true, mode:0o700});
  const file = join(dir, "provider_config.json");
  const legacy = join(dir, "config.json");
  const state = {reads:0, rows:[]};
  const server = createServer(async (req, res) => {
    assert.equal(req.url, "/v1/models");
    state.reads++;
    if (state.before) await state.before();
    res.writeHead(200, {"Content-Type":"application/json"});
    res.end(JSON.stringify({data:state.rows}));
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  t.after(async () => { server.close(); await rm(home,{recursive:true,force:true}); });
  const apiUrl = "http://127.0.0.1:" + server.address().port + "/v1";
  const config = {
    providerConfigRules:{providerRules:[{providerName:"ModelWarden",providerId:"custom:proxy",
      config:{group:"standard-personal",api:{type:api,baseUrl:apiUrl},personalModelIds:["manual","old"],modelOrder:["old","manual"]}},
      {providerId:"custom:other",providerName:"Unrelated",config:{group:"standard-personal",personalModelIds:["old"]}}]},
    modelConfigRules:{
      providerModelRules:[
        {providerId:"custom:proxy",modelId:"old",config:{properties:{contextWindow:4192}}},
        {providerId:"custom:other",modelId:"old",config:{properties:{contextWindow:8000}}}
      ],
      manualProviderModelRules:[{providerId:"custom:proxy",modelId:"manual",config:{enabled:true}}],
    }
  };
  const doc = {schemaVersion:1,config};
  const save = async () => writeFile(file,JSON.stringify(doc),{mode:0o600});
  await save();
  await writeFile(legacy,'{"provider":{}}',{mode:0o600});
  const run = async (...args) => {
    const { stdout, stderr } = await promisify(execFile)(process.execPath,[script,...args],{
      env:{...process.env,HOME:home,USERPROFILE:home,XDG_CACHE_HOME:join(home,"cache")},
      cwd:home,timeout:14000,
    });
    assert.equal(stdout,"");
    assert.equal(await readFile(legacy,"utf8"),'{"provider":{}}');
    return stderr;
  };
  return {state,doc,config,save,file,run,read:async()=>JSON.parse(await readFile(file,"utf8"))};
}

for (const api of ["openai-chat-completions","openai-responses","anthropic-messages"]) {
  test("personal registry maps images and effort without overwriting users on "+api,async t=>{
    const f=await setup(t,api);
    const levels = ["off","low","medium","high","xhigh","max"];
    const row={context:64000,output:8000,reasoning:true,variants:Object.fromEntries(levels.map(v=>[v,{}])),
      options:{reasoning_effort:"medium"},capabilities:{input:{text:true,image:true},toolcall:true}};
    const synthetic=[...Array(15)].map((_,i)=>({ ...row,id:"sample-"+i,
      variants:{...row.variants,["ignore-"+i]:{reasoning_effort:"unsupported"}},
      capabilities:{input:{text:true,image:i%2===0},toolcall:i%3===0},
    }));
    f.state.rows=[{...row,id:"old"},{...row,id:"manual"},...synthetic];
    await f.run("--check");
    assert.deepEqual(await f.read(),f.doc);
    await f.run("--force");
    const {providerConfigRules:{providerRules},modelConfigRules:models}=(await f.read()).config;
    assert.deepEqual(providerRules[0].config.personalModelIds,["manual","old",...synthetic.map(m=>m.id)]);
    assert.deepEqual(providerRules[0].config.modelOrder,["old","manual",...synthetic.map(m=>m.id)]);
    assert.deepEqual(providerRules[1],f.config.providerConfigRules.providerRules[1]);
    assert.deepEqual(models.manualProviderModelRules,f.config.modelConfigRules.manualProviderModelRules);
    assert.deepEqual(models.providerModelRules[1],f.config.modelConfigRules.providerModelRules[1]);
    assert.equal(models.providerModelRules[0].config.properties.contextWindow,4192);
    assert.equal(models.providerModelRules.length,17);
    for(const entry of synthetic) {
      const current=models.providerModelRules.find(m=>m.modelId===entry.id).config;
      assert.equal(current.properties.inputFormat.supportsImage,entry.capabilities.input.image);
      assert.equal(current.properties.supportsToolCall,entry.capabilities.toolcall);
      assert.equal(current.properties.contextWindow,row.context);
      assert.equal(current.optionSpecs.maxOutputTokens.max,row.output);
      const opts=current.optionSpecs.reasoningLevel;
      assert.deepEqual(opts.values,["off","low","high","xhigh","max","medium"]);
      assert.match(opts.map,api==="openai-responses"?/reasoning.*effort/:api==="anthropic-messages"?/output_config/:/reasoning_effort/);
    }
    const before=await f.read();
    assert.deepEqual(JSON.parse(await readFile(f.file+".bak-modelwarden","utf8")),f.doc);
    await f.run();
    assert.deepEqual(await f.read(),before);
    assert.equal(f.state.reads,2);
    // Explicit edits made between syncs belong to the user.
    before.config.modelConfigRules.providerModelRules[2].config.properties.contextWindow=2048;
    await writeFile(f.file,JSON.stringify(before));
    f.state.rows[2].capabilities.input.image=false;
    f.state.rows[2].context=8192;
    await f.run("--force");
    const updated=(await f.read()).config.modelConfigRules.providerModelRules[2].config;
    assert.equal(updated.properties.inputFormat.supportsImage,false);
    assert.equal(updated.properties.contextWindow,2048);
  });
}

test("unusable or ambiguous personal catalogs and concurrent edits are preserved",async t=>{
  const f=await setup(t);
  f.state.rows=[{id:"unsafe"},{id:"__proto__"}];
  await f.run("--force");
  assert.deepEqual(await f.read(),f.doc);
  f.state.rows=[{id:"new",context:1024,reasoning:false,capabilities:{input:{image:false}}}];
  const providers=f.config.providerConfigRules.providerRules;
  providers[1].providerName="ModelWarden";
  await f.save();
  await f.run("--force");
  assert.deepEqual(await f.read(),f.doc);
  providers[1].providerName="Other";
  f.doc.schemaVersion=22;
  await f.save();
  await f.run("--force");
  assert.deepEqual(await f.read(),f.doc);
  f.doc.schemaVersion=1;
  await f.save();
  f.state.before=async()=>{ providers[1].providerName="Owner edit"; await f.save(); };
  await f.run("--force");
  assert.equal(providers[1].providerName,"Owner edit");
  assert.deepEqual(await f.read(),f.doc);
  assert.equal(f.state.reads,2);
  if (process.platform !== "win32") {
    await chmod(f.file,0o664);
    await f.run("--force");
    assert.equal(f.state.reads,2);
    const target=f.file+".owner";
    await writeFile(target,JSON.stringify(f.doc),{mode:0o600});
    await rm(f.file); await symlink(target,f.file);
    await f.run("--force");
    assert.equal(f.state.reads,2);
    assert.deepEqual(await f.read(),f.doc);
  }
});
