import * as T from 'three'
const $=id=>document.getElementById(id), host=$('view')
const {parts,b64}=JSON.parse($('payload').textContent)
const groups={'10':'Display & factory tail','20':'Main board','30':'Frame & controls','40':'Haptics & supports','50':'Rear cover','60':'F1 jumper','70':'Cell & wiring'}
const headings={'10':'Front lens and display','20':'138 SMT + 7 local','30':'Frame and controls','40':'Actuator and mounting','50':'Ribbed back','60':'39-way panel link','70':'Protected cell target'}
const notes={
 '10':'The cover includes a 0.40 mm cover and 0.05 mm optical bond. The keyboard is illustrative. The glass, folded tail and panel socket are separate objects.',
 '20':'138 factory placements, 7 locally fitted parts, the carrier and its exposed lands. Inspect the traces in KiCad. The display socket model includes the seated slot.',
 '30':'The rear cover guides the four probes over J4. The individual key and slider envelopes represent their resting positions. Check travel on samples.',
 '40':'The lid carries M1. Its 8.40 mm envelope fits the 9.80 mm opening on the left. Red and blue go to the floating driver pads. Verify the actual boot and wire paths before bonding.',
 '50':'A ribbed 0.80 mm insulating back with light windows and a guide for the removable pogo head. The four copper targets are 2.60 mm below the surface.',
 '60':'12.40 mm by 12.00 mm. Both 39-contact tips are 0.20 mm thick. The 5.10 mm free web crosses a 1.85 mm step. Test the latch clearance with an actual panel.',
 '70':'The 48.50 × 17.00 × 3.00 mm protected pack is an unsourced maximum envelope. The PCM location and lead paths are illustrative.'
}
let selected=null,kind='inside',groupOpen=new Set(),showLabels=true,animation=0,scale=1,amount=.70
const scene=new T.Scene(),body=new T.Group(),camera=new T.OrthographicCamera(-60,60,55,-55,1,900)
scene.add(body)
camera.position.z=400
const view=new T.WebGLRenderer({antialias:true,alpha:true,preserveDrawingBuffer:true})
view.setPixelRatio(Math.min(window.devicePixelRatio,2))
host.prepend(view.domElement)
const sky=new T.HemisphereLight(0xf6fbff,0xf2eade,1.76)
scene.add(sky)
for(const [x,y,z,c,i] of [[-72,93,100,0xfff7e9,1.86],[65,48,48,0xe0fbff,.7],[35,-50,-65,0x9ed8f0,1.3]]){
 const l=new T.DirectionalLight(c,i);l.position.set(x,y,z);scene.add(l)
}
const layer=(p)=>p.title.slice(0,2)
const tab=(p)=>p.title.split(' ')[0]
function assemble(p,data){
 const geom=new T.BufferGeometry()
 geom.setAttribute('position',new T.BufferAttribute(new Float32Array(data,p.off,p.n*3),3))
 geom.setIndex(new T.BufferAttribute(new Uint32Array(data,p.off+p.n*12,3*p.faces),1))
 geom.computeVertexNormals()
 const metal=['Pads','J3','Y1','Y2'].includes(p.ref)||['44','71','19'].includes(layer(p))
 const mat=new T.MeshStandardMaterial({color:p.color,roughness:metal?.48:.69,metalness:metal?.26:.09,side:T.DoubleSide,flatShading:true})
 p.mesh=new T.Mesh(geom,mat)
 p.mesh.position.set(-24.9,33.05,-3.5)
 p.mesh.userData.entry=p
 p.mesh.name=p.title
 p.visible=true
 p.id=parts.indexOf(p)
 body.add(p.mesh)
}
function screen(){
 const canvas=document.createElement('canvas')
 canvas.width=768;canvas.height=1024
 const g=canvas.getContext('2d')
 function rect(x,y,w,h,r,c){g.fillStyle=c;g.beginPath();g.roundRect(x,y,w,h,r);g.fill()}
 function t(s,x,y,size,c='#edf7f3',bold=500,align='left'){
   g.font=bold+' '+size+'px "Segoe UI", Arial';g.fillStyle=c;g.textAlign=align;g.fillText(s,x,y)
 }
 rect(0,0,768,1024,0,'#0c2329')
 t('09:41',35,47,26,'#b1c7c9',600)
 t('OFFLINE    ·    84%',727,47,23,'#b2d1cd',600,'right')
 rect(30,83,80,80,40,'#447570');t('A',70,139,42,'#dff6df',700,'center')
 t('Avery',132,120,38,'#f2f8ed',600);t('Local draft',132,158,26,'#9ac2bd')
 t('•••',725,137,45,'#c3d5d5',600,'right')
 rect(22,189,724,2,0,'#204247')
 rect(32,231,490,88,26,'#233f44');t('Meet by the river at six?',59,288,36)
 rect(214,355,522,89,26,'#135752');t('I’ll bring the field guide.',244,413,36)
 rect(23,488,619,95,31,'#1a3a40');t('See you there',54,549,37)
 rect(290,510,3,48,1,'#a2e8c5');rect(658,488,91,92,33,'#a0e8c2');t('↑',703,554,60,'#11453b',700,'center')
 for(let j=0;j<3;j++){
  const str=['QWERTYUIOP','ASDFGHJKL','ZXCVBNM'][j]
  const w=75.24
  for(let i=0;i<str.length;i++){
   const x=(768-w*str.length)*.5+i*w, y=619+j*99
   rect(x+3,y,w-6,90,13,'#29464e')
   t(str[i],x+w*.5,y+60,40,'#e6f1ed',550,'center')
  }
 }
 rect(11,817,95,90,14,'#183c40');t('↑',58,876,42,'#d7e9e7',500,'center')
 rect(663,817,95,90,14,'#183c40');t('⌫',710,876,40,'#d7e9e7',500,'center')
 for(const [label,x,w] of [['123',10,135],['.',152,75],['space',234,360],['return',601,155]]){
  rect(x,916,w,88,16,'#264149');t(label,x+w/2,971,32,'#e0efea',550,'center')
 }
 const map=new T.CanvasTexture(canvas);map.colorSpace=T.SRGBColorSpace
 map.anisotropy=Math.min(8,view.capabilities.getMaxAnisotropy())
 const surface=new T.Mesh(new T.PlaneGeometry(49.3056,65.7408),new T.MeshBasicMaterial({map}))
 surface.rotation.y=Math.PI
 surface.position.set(24.9,-33.05081,-.012)
 parts.find(p=>layer(p)==='12').mesh.add(surface)
}
const shifts={
'11':-51,'12':-51,'13':-41,'14':-34,'15':-34,'16':-34,'17':-34,'18':-34,'19':-34,'1A':-34,'1B':-34,
'31':-17,'37':-24,'38':47,'32':-12,'33':-12,'34':34,'35':30,'36':-21,'41':-11,'42':-11,'43':-8,'44':1,'45':1,'46':1,'47':0,'48':33,'49':33,'4A':32,
'51':53,'52':53,'53':53,'55':48,'61':21,'62':21,'63':21,'64':21,'65':21,'71':8,'72':8,'73':8,'74':8}
const visible=p=>p.visible&&(kind!=='board'||p.g==='20')
function place(){
 for(const p of parts){
    const l=layer(p),board=p.g==='20'
    const dz=board?(p.ref==='U1'?(kind==='board'?-18:-8):p.ref==='PCB'?0:p.ref==='Pads'?(kind==='board'?3:0):kind==='board'?21:7):shifts[l]||0
    p.mesh.visible=visible(p)
    p.mesh.position.z=-3.15+dz*amount
    p.mesh.position.x=-24.9+(l==='47'?-17:l==='32'?3:l==='33'?-3:0)*amount
    p.mesh.position.y=(kind==='board'?24.9:kind==='link'?36:33.05)+(['32','33'].includes(l)?9*amount:0)
    p.mesh.material.emissive.set(p===selected?0x8e4910:0)
 }
}
const captionSets={
 open:[['J1','J1',24,-30,4.5],['Pads','J4 · USB',45.45,-24,3.70],['48','M1 · LRA',8.3,-22.5,5.35],['71','Pack',24,-60,5.4],['61','F1',25,-36,3],['U4','U4 · BLE',7,-7,5.10]],
 link:[['J1','J1 · board',27,-29.5,5],['1B','Panel',25,-41,3]],
 inside:[['11','Lens',1.3,-57,0],['15','Factory flex',16,-58,1.6],['31','Frame',16,2,3],['U1','P4',29,-16,3.9],['61','F1',25,-36,3],['71','Cell',32,-59,4.5],['51','Rear',43,-5,6.3],['51','Probe guide',47,-24,4.75],['48','Haptic motor',8.3,-22.5,4.3]],
 board:[['U4','U4 · BLE',10,-6,5.10],['U1','U1 · P4',28,-16.35,5.10],['U6','U6 · SE050',34.6,-28,5],['J1','J1 · DSI',25,-31,4],['U11','U11',6,-38,4],['U2','U2',46,-41,4],['PCB','M1 well',8.30,-22.5,3.70],['Pads','J4 · USB',45.45,-24,3.70],['L1','L1',40.65,-44,5.25]],
 back:[['51','Rear USB',45.45,-24,6.3],['51','Power',43,-1,6.3],['51','Lockdown',20,-1,6.3],['51','Wake',18,-9.2,6.3],['51','LEDs',47,-45,6.3]],
 profile:[['51','6.30 mm',41,-59,6.30]],front:[]}
function caption(){
 const el=$('captions');el.innerHTML=''
 if(!showLabels||selected)return
 const placed=[]
 for(const [id,label,x,y,z] of captionSets[kind]){
   if(kind==='inside'&&amount<.36)continue
   const item=parts.find(p=>tab(p)===id)
   if(!item||!item.mesh.visible)continue
   const v=item.mesh.localToWorld(new T.Vector3(x,y,z)).project(camera)
   const a=(1+v.x)*host.clientWidth/2,b=(1-v.y)*host.clientHeight/2
   if(a<25||b<9||a>host.clientWidth-23||b>host.clientHeight-10||placed.some(([x0,y0])=>Math.abs(x0-a)<72&&Math.abs(y0-b)<24))continue
   placed.push([a,b]);const n=document.createElement('div');n.className='cap';n.style.cssText='left:'+a+'px;top:'+b+'px';n.textContent=label;el.append(n)
 }
}
function draw(){
 const w=host.clientWidth||720,h=host.clientHeight||540
 const factor=kind==='inside'?(1-amount)*.74+amount:1
 const d=(kind==='board'?Math.max(60,64*h/w):kind==='profile'?Math.max(91,40*h/w):kind==='link'?Math.max(34,29*h/w):
          kind==='inside'?Math.max(129*factor,148*factor*h/w):Math.max(88,64*h/w))*.5/scale
 camera.top=d;camera.bottom=-d;camera.right=d*w/h;camera.left=-camera.right
 camera.updateProjectionMatrix()
 place();view.render(scene,camera);caption()
}
function resize(){
 view.setSize(host.clientWidth,host.clientHeight)
 draw()
}
function detail(){
 const el=$('detail')
 if(!selected){
    const titles={open:'Under the cover',link:'F1-B · 12.40 mm',inside:'Assembly · '+parts.length+' named parts',board:'PCB · 49.8 × 49.8 × 1.0 mm',front:'Soft keyboard · 4.83 mm pitch',back:'Power, lockdown and wake',profile:'6.30 mm target'}
    const blurbs={open:'Four exposed lands accept the keyed pogo fixture. The pack sits beyond the edge of the PCB.',link:'The contacts face the glass at both ends. The middle 5.10 mm crosses the height change. Rotate to see the short offset between the sockets.',inside:'This local model uses the coloured STEP assembly. Selecting a part reveals its size, function and source code where available.',board:notes['20'],front:notes['10'],back:'The removable probe head enters the four rear bores. The offset pair keys the guide. One slide turns off main power. The charger and clock stay powered. The other is lockdown, which cuts radio power and USB data.',profile:notes['40']}
    {
      blurbs.link=notes['60']
      blurbs.inside='P63 nominal STEP model. Select any part to see its role and size. The switch travel, wire paths and pack need physical checks.'
      blurbs.open='Cover hidden with the motor shown in place. The motor bonds to the inside of the back and lifts out of the board opening with it.'
      blurbs.profile='The outside of the cover is Z0. Board B and F are at 2.70 and 3.70 mm. The shields reach 5.10. The back starts at 5.50 mm.'
    }
    el.innerHTML='<h3>'+titles[kind]+'</h3><p>'+blurbs[kind]+'</p>'
    return
 }
 const q=selected,b=q.box
 el.innerHTML='<h3>'+q.title+'</h3><div class="mono">'+[3,4,5].map(i=>(b[i]-b[i-3]).toFixed(2)).join(' × ')+' mm</div>'+
  '<p>'+(q.fn||notes[q.g])+'</p>'+(q.code?'<a target="_blank" rel="noreferrer" href="https://jlcpcb.com/partdetail/'+q.code+'">'+q.code+' ↗</a>':'')+
  '<div class="bar"><button id="hide">'+(q.visible?'Hide':'Show')+'</button><button id="isolate">Isolate</button><button id="done">Deselect</button></div>'
 $('hide').onclick=()=>{q.visible=!q.visible;list();detail();draw()}
 $('isolate').onclick=()=>{parts.forEach(p=>p.visible=p===q);list();draw()}
 $('done').onclick=()=>select(null)
}
function list(){
 const el=$('list'),old=el.scrollTop,query=$('query').value.toLowerCase()
 el.innerHTML=''
 for(const k of ['20','10','60','70','30','40','50']){
   const team=parts.filter(p=>p.g===k)
   const show=team.filter(p=>(p.title+' '+p.fn+' '+p.code+' '+groups[k]).toLowerCase().includes(query))
   if(!show.length)continue
   const open=query||groupOpen.has(k)
   const line=document.createElement('div');line.className='tog'
   line.innerHTML='<input type="checkbox" aria-label="Show '+groups[k]+'"><button>'+(open?'− ':'+ ')+groups[k]+'</button><span>'+show.length+'</span>'
   const check=line.firstChild
   check.checked=team.every(visible);check.indeterminate=!check.checked&&team.some(visible)
   check.onchange=()=>{if(k!=='20'&&kind==='board')preset('inside');team.forEach(p=>p.visible=check.checked);list();draw()}
   line.querySelector('button').onclick=()=>{open?groupOpen.delete(k):groupOpen.add(k);list()}
   el.append(line)
   if(open)for(const p of show.sort((a,b)=>a.title.localeCompare(b.title,'en',{numeric:true}))){
      const row=document.createElement('button');row.className='entry'+(p===selected?' sel':'')
      row.title=p.title;row.style.opacity=visible(p)?1:.52
      row.innerHTML='<i style="background:'+p.color+'"></i>'+p.title
      row.onclick=()=>{if(p.g!=='20'&&kind==='board')preset('inside');p.visible=true;select(p,false)}
      el.append(row)
   }
 }
 el.scrollTop=old
}
function select(p,scroll=true){
 selected=p
 if(p)groupOpen.add(p.g)
 list();detail();draw()
 if(scroll)document.querySelector('.entry.sel')?.scrollIntoView({block:'nearest'})
}
function stop(){cancelAnimationFrame(animation);animation=0;$('play').textContent='▶'}
function spread(n){amount=n;$('amount').value=Math.round(amount*100);$('val').textContent=$('amount').value+'%';draw()}
function preset(k){
 stop();kind=k;scale=1;selected=null;parts.forEach(p=>p.visible=true)
 $('query').value='';groupOpen.clear()
 if(k==='open') parts.forEach(p=>p.visible=p.g!=='50'&&!['34','35','38'].includes(layer(p)))
 if(k==='link') parts.forEach(p=>p.visible=p.g==='60'||['J1','1A','1B'].includes(tab(p)))
 body.rotation.set(...{open:[.04,-.17,0],link:[.05,1.14,.035],inside:[.32,-.97,.05],front:[0,Math.PI,0],back:[0,0,0],board:[0,0,0],profile:[.015,-1.56,0]}[k],'XYZ')
 for(const b of document.querySelectorAll('[data-go]'))b.classList.toggle('on',b.dataset.go===k)
 showLabels=!['front','profile','link'].includes(k);$('labels').classList.toggle('on',showLabels)
 spread(k==='inside'?.70:0);list();detail()
}
function events(){
 $('labels').onclick=()=>{showLabels=!showLabels;$('labels').classList.toggle('on',showLabels);draw()}
 $('reset').onclick=()=>preset(kind)
 document.querySelectorAll('[data-go]').forEach(b=>b.onclick=()=>preset(b.dataset.go))
 $('amount').oninput=e=>{stop();if(!['board','inside'].includes(kind)){
   const v=+e.target.value;preset('inside');e.target.value=v
 }if(kind==='board'&&Math.abs(body.rotation.y)<.1)body.rotation.set(.25,.43,0)
 spread(+e.target.value/100)}
 $('query').oninput=list
 $('clear').onclick=()=>{parts.forEach(p=>p.visible=true);$('query').value='';groupOpen.clear();select(null)}
 function zoom(f){scale=T.MathUtils.clamp(scale*f,.35,6);draw()}
 $('minus').onclick=()=>zoom(.83);$('plus').onclick=()=>zoom(1.21)
 host.addEventListener('wheel',e=>{e.preventDefault();zoom(Math.exp(e.deltaY*-.0015))},{passive:false})
 const ray=new T.Raycaster()
 function hit(e){
   const box=host.getBoundingClientRect()
   ray.setFromCamera({x:2*(e.clientX-box.left)/box.width-1,y:1-2*(e.clientY-box.top)/box.height},camera)
   return ray.intersectObjects(parts.filter(visible).map(p=>p.mesh),false)[0]?.object.userData.entry
 }
 let pointer
 host.onpointerdown=e=>{host.setPointerCapture(e.pointerId);pointer={x:e.clientX,y:e.clientY,length:0};$('tip').hidden=true}
 host.onpointermove=e=>{
   if(!pointer){
     if(e.pointerType!=='mouse')return
     const p=hit(e),tip=$('tip');tip.hidden=!p
     if(p){const h=host.getBoundingClientRect();tip.textContent=p.title
       tip.style.left=Math.max(0,Math.min(h.width-tip.offsetWidth-1,e.clientX-h.left+12))+'px';tip.style.top=(e.clientY-h.top+12)+'px'}
     return
   }
   const dx=e.clientX-pointer.x,dy=e.clientY-pointer.y
   pointer.x=e.clientX;pointer.y=e.clientY;pointer.length+=Math.hypot(dx,dy)
   if(pointer.length>3){body.rotateOnWorldAxis(new T.Vector3(0,1,0),dx*.009);body.rotateOnWorldAxis(new T.Vector3(1,0,0),dy*.009);draw()}
 }
 host.onpointerup=e=>{if(pointer&&pointer.length<=3)select(hit(e)||null);pointer=null}
 host.onpointerleave=()=>{$('tip').hidden=true}
 host.onpointercancel=()=>{pointer=null}
 $('play').onclick=()=>{
    if(animation){stop();return}
    if(kind!=='inside')preset('inside')
    const t0=performance.now(),phi=Math.acos(1-2*amount)
    $('play').textContent='Ⅱ'
    const frame=t=>{spread(.5-.5*Math.cos((t-t0)*.00105+phi));animation=requestAnimationFrame(frame)}
    frame(t0)
 }
 new ResizeObserver(resize).observe(host)
}
async function start(){
 const raw=Uint8Array.from(atob(b64),c=>c.charCodeAt(0))
 const data=await new Response(new Blob([raw]).stream().pipeThrough(new DecompressionStream('gzip'))).arrayBuffer()
 parts.forEach(p=>assemble(p,data))
 screen()
 const hashMode=()=>Object.hasOwn(captionSets,location.hash.slice(1))?location.hash.slice(1):'inside'
 preset(hashMode());events();resize()
 window.addEventListener('hashchange',()=>preset(hashMode()))
 $('wait').hidden=true;host.dataset.leaves=parts.length
}
start().catch(e=>{$('wait').textContent=e.message;console.error(e)})
