import {createRequire} from 'node:module';
import path from 'node:path';
import assert from 'node:assert/strict';
import {setTimeout as sleep} from 'node:timers/promises';
const web=path.resolve(process.cwd(),'web');
const require=createRequire(path.join(web,'package.json'));
const React=require('react');
const {createElement:h}=React;
const {act,create}=require('react-test-renderer');
const {MemoryRouter}=require('react-router-dom');
const {createJiti}=require('jiti');
const jiti=createJiti(path.join(web,'package.json'), {jsx:true,alias:{'@':path.join(web,'src')},fsCache:false});
const origin='http://127.0.0.1:'+process.argv[2];
const mode=process.argv[3];
const location=new URL('/config/providers.registry',origin);
const nativeFetch=globalThis.fetch;
const trace=[];
Object.assign(globalThis,{
  React,location,window:Object.assign(new EventTarget(),{location,confirm:()=>true}),
  IS_REACT_ACT_ENVIRONMENT:true,
  fetch:async(input,init)=>{
    const url=new URL(input,origin);
    assert.equal(url.origin,origin);
    assert.equal(url.pathname,'/api/config/provider-registry');
    if(init?.method==='PUT'){
      const data=JSON.parse(init.body);
      assert.ok(data.expected.revision);
      assert.ok(!data.registry.revision);
      assert.ok(Object.values(data.registry.connections).every(c=>c.auth.api_key==='***MASKED***'));
    }
    const response=await nativeFetch(url,{...init,redirect:'error'});
    trace.push([init?.method||'GET',response.status]);
    return response;
  }
});
const {default:Editor}=await jiti.import(path.join(web,'src/components/sections/ProviderRegistryEditor.tsx'));
const {ConfigDraftProvider}=await jiti.import(path.join(web,'src/lib/draftStore.tsx'));
const {getProviderRegistry}=await jiti.import(path.join(web,'src/lib/api.ts'));
const views=[];
async function waitFor(check) {
  for(let round=0;round<200;round++){
    if(check()) return;
    await act(async()=>{await sleep(25);});
  }
  throw Error('Timed out with requests '+JSON.stringify(trace));
}
const opened=[];
async function open() {
  let renderer;
  let writes=0;
  await act(async()=>{
    renderer=create(h(ConfigDraftProvider,null,h(MemoryRouter,{initialEntries:['/config/providers.registry?model=openai.old']},
      h(Editor,{onSaved:()=>writes++}))));
  });
  opened.push(renderer);
  const textarea=()=>renderer.root.findByType('textarea');
  const button=(text)=>renderer.root.findAllByType('button').find(b=>String(b.props.children).includes(text));
  const error=()=>renderer.root.findAllByProps({role:'alert'})[0]?.children.join('')||'';
  await waitFor(()=>renderer.root.findAllByType('textarea').length>0||error());
  if(error())throw Error('open failed '+error().slice(0,180));
  const read=()=>JSON.parse(textarea().props.value);
  const save=async(model)=>{
    const doc=read();
    doc['openai.old'].model=model;
    await act(async()=>textarea().props.onChange({target:{value:JSON.stringify(doc)}}));
    const before=writes;
    assert.equal(button('Save').props.disabled,false);
    await act(async()=>button('Save').props.onClick());
    await waitFor(()=>error()||writes>before);
    return writes-before;
  };
  const capture=(name)=>{
    const fields=read();
    const model=fields['openai.old'];
    const controls=renderer.root.findAllByType('button').map(b=>String(b.props.children));
    const alert=error();
    if(alert)assert.match(alert,/registry changed.*reload/i);
    const detail=model ? {key:'openai.old',provider:model.provider,upstream:model.model}
      : {allConnectionKeysMasked:Object.values(fields).every(c=>c.auth.api_key==='***MASKED***')};
    views.push({name, controls, selectedSection:textarea().props['aria-label'],...detail,
       alert:alert?'Registry changed. Reload required.':undefined});
  };
  return {read,save,error,button,textarea,capture};
}
try{
  const initial=await getProviderRegistry();
  assert.deepEqual(Object.keys(initial.models).sort(),['openai.new','openai.old','openai.shared']);
  assert.ok(Object.values(initial.connections).every(c=>c.auth.api_key==='***MASKED***'));
  assert.equal(initial.models['openai.old'].provider,'legacy.openai.old');
  const first=await open();
  if(mode==='edit'){
    const other=await open();
    assert.equal(first.read()['openai.old'].model,'old');
    first.capture('Initial model');
    assert.equal(await first.save('web.edited.v5'),1,first.error());
    assert.equal(first.read()['openai.old'].model,'web.edited.v5');
    first.capture('Saved model');
    const current=await getProviderRegistry();
    assert.notEqual(current.revision,initial.revision);
    assert.deepEqual(current.connections,initial.connections);
    assert.deepEqual(current.models['openai.shared'],initial.models['openai.shared']);
    assert.deepEqual(current.models['openai.new'],initial.models['openai.new']);
    assert.equal(await other.save('obsolete.write'),0);
    assert.match(other.error(),/registry changed.*reload/i);
    assert.equal(other.read()['openai.old'].model,'obsolete.write');
    other.capture('Stale second editor kept the draft');
    assert.deepEqual(await getProviderRegistry(),current);
    await act(async()=>other.button('Reload').props.onClick());
    await waitFor(()=>other.read()['openai.old'].model==='web.edited.v5');
    assert.equal(other.error(),'');
    other.capture('Reloaded second editor');
    await act(async()=>first.button('Connections').props.onClick());
    assert.ok(Object.values(first.read()).every(c=>c.auth.api_key==='***MASKED***'));
    first.capture('Connection settings');
    console.log(JSON.stringify({mode,trace,save:true,masked:true,staleRefused:true,draftPreserved:true,reloaded:true,dottedRefs:true,views}));
  }else{
    assert.equal(first.read()['openai.old'].model,'web.edited.v5');
    assert.equal(first.read()['openai.new'].model,'new');
    assert.equal(first.read()['openai.shared'].model,'support');
    first.capture('Fresh editor after daemon restart');
    console.log(JSON.stringify({mode,trace,masked:true,readback:true,siblingSelections:true,views}));
  }
}finally{
  for(const renderer of opened) await act(async()=>renderer.unmount());
}
