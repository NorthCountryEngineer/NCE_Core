/* Synthetic browser-event regression; no network, credentials, or real robot. */
const fs=require('node:fs'),vm=require('node:vm'),assert=require('node:assert/strict'),path=require('node:path');
const source=fs.readFileSync(path.join(__dirname,'../templates/platform_services/edge_face_editor.js.html'),'utf8');
const device='11111111-1111-4111-8111-111111111111';
function app(storage=new Map(),online=true,pending=null,replies=[]) {
  const nodes={},requests=[],queue=[...replies],widths=[];
  const pen=new Proxy({}, {get:(_,key)=>()=>{},set:(_,key,value)=>{if(key==='lineWidth')widths.push(value);return true;}});
  function node(id){return nodes[id]??={value:'',disabled:false,textContent:'',events:{},classList:{toggle(){}},append(){},addEventListener(k,v){this.events[k]=v;},getContext(){return pen;},getBoundingClientRect(){return {left:0,top:0,width:800,height:416};},setPointerCapture(){},width:800,height:416};}
  const config={device_id:device,emotions:['happy','sad'],parts:['left_eye','right_eye','mouth','detail'],capable:true,device_online:online,request_url:'/requests',pending};
  node('face-editor-data').textContent=JSON.stringify(config);node('face-part').value='left_eye';node('face-width').value='12';
  const sandbox={document:{getElementById:node,createElement:()=>({}),querySelector:()=>({value:'synthetic-csrf'})},window:{addEventListener(){}},sessionStorage:{getItem:k=>storage.get(k)??null,setItem:(k,v)=>storage.set(k,v),removeItem:k=>storage.delete(k)},location:{href:'https://core.test/editor',origin:'https://core.test'},URL,crypto:{randomUUID:()=>device},confirm:()=>true,setTimeout:fn=>fn(),fetch:async(url,opts={})=>{requests.push({url:String(url),...opts});const value=queue.shift();if(value instanceof Error)throw value;assert.ok(value,'Unexpected request');return {ok:true,redirected:false,json:async()=>value};}};
  vm.runInNewContext(source,sandbox);
  function draw(){const canvas=node('face-canvas');canvas.events.pointerdown({pointerType:'pen',pointerId:1,clientX:100,clientY:100,preventDefault(){}});canvas.events.pointermove({pointerId:1,clientX:200,clientY:120});canvas.events.pointerup({pointerId:1});}
  function reply(operation,revision,drawing){const action={operation,emotion:node('face-emotion').value};queue.push({device_online:true,job:{status:'queued',face_design:action,poll_url:'/status'}},{device_online:true,job:{status:'succeeded',face_design:action,result:{result:{emotion:action.emotion,revision,drawing}}}});}
  return {node,requests,queue,widths,storage,draw,reply};
}
(async()=>{
  const first=app();assert.equal(first.requests.length,0);assert.equal(first.node('face-save').disabled,true);
  first.reply('get',0,null);await first.node('face-load').events.click();assert.match(first.node('face-revision').textContent,/revision 0/);
  first.draw();assert.equal(first.node('face-save').disabled,false);assert.ok(first.widths.includes(24),'12px robot stroke scales to 24px in the 800px editor');
  const art={schema_version:1,strokes:[{part:'left_eye',width:12,points:[[125,240],[250,288]]}]};
  first.reply('save',1,art);await first.node('face-save').events.click();
  const sent=JSON.parse(first.requests.findLast(r=>r.method==='POST').body);assert.equal(sent.face_design.expected_revision,0);assert.deepEqual(sent.face_design.drawing,art);assert.match(first.node('face-revision').textContent,/revision 1/);
  first.queue.push(new Error('synthetic timeout'));await first.node('face-save').events.click();assert.equal(first.requests.filter(r=>r.method==='POST').length,3);assert.match(first.node('face-status').textContent,/No request was replayed/);assert.equal(first.node('face-save').disabled,true);

  const storage=new Map(),offline=app(storage,false);offline.draw();assert.equal(offline.requests.length,0);assert.equal(storage.size,1);assert.ok([...storage.values()].every(v=>v.length<=49152));
  const reloaded=app(storage,true);assert.equal(reloaded.requests.length,0);assert.match(reloaded.node('face-count').textContent,/1\/64/);assert.match(reloaded.node('face-revision').textContent,/No device-confirmed/);assert.equal(reloaded.node('face-save').disabled,true);
  reloaded.reply('get',8,null);await reloaded.node('face-load').events.click();assert.match(reloaded.node('face-count').textContent,/1\/64/);assert.equal(reloaded.node('face-save').disabled,false);assert.match(reloaded.node('face-status').textContent,/local draft was kept/);
  reloaded.reply('save',9,art);await reloaded.node('face-save').events.click();assert.equal(JSON.parse(reloaded.requests.findLast(r=>r.method==='POST').body).face_design.expected_revision,8);assert.equal(storage.size,0);
  storage.set(`nce-face-draft-v1:${device}:happy`,JSON.stringify({schema_version:1,strokes:[{part:'script',width:12,points:[[0,0]]}]}));const invalid=app(storage);assert.match(invalid.node('face-count').textContent,/0\/64/);assert.equal(storage.size,0);
  const sadArt={schema_version:1,strokes:[{part:'mouth',width:8,points:[[90,80]]}]};
  storage.set(`nce-face-draft-v1:${device}:happy`,JSON.stringify(art));storage.set(`nce-face-draft-v1:${device}:sad`,JSON.stringify(sadArt));
  const pending={status:'queued',face_design:{operation:'get',emotion:'sad'},poll_url:'/status'};
  const switched=app(storage,true,pending,[{device_online:true,job:{...pending,status:'succeeded',result:{result:{emotion:'sad',revision:4,drawing:null}}}}]);
  await new Promise(resolve=>setImmediate(resolve));
  assert.equal(switched.node('face-emotion').value,'sad');assert.match(switched.node('face-revision').textContent,/revision 4/);assert.match(switched.node('face-count').textContent,/1\/64 strokes · 1\/2048/);
  switched.reply('save',5,sadArt);await switched.node('face-save').events.click();assert.deepEqual(JSON.parse(switched.requests.findLast(r=>r.method==='POST').body).face_design.drawing,sadArt);assert.ok(storage.has(`nce-face-draft-v1:${device}:happy`));
  console.log('PASS: explicit requests, semantic geometry, robot-width parity, CAS, no replay, bounded offline draft reload, pending expression isolation');
})().catch(error=>{console.error(error);process.exitCode=1;});
