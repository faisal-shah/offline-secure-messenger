'use strict'
const $ = id => document.getElementById(id)
const data = JSON.parse($('payload').textContent)
function tag(type,text){
  const e=document.createElement(type)
  if(text!==undefined)e.textContent=text
  return e
}
function tabs(id,options,act){
  const items = Object.entries(options).map(([key,name])=>{
    const b=tag('button',name)
    b.dataset.key=key
    b.onclick=()=>{
      for(const t of items)t.setAttribute('aria-pressed',String(b===t))
      act(key)
    }
    return b
  })
  $(id).replaceChildren(...items)
  items[0].click()
}
const captions={
 inside:'196 labeled parts from the re-imported STEP assembly. Open the 3D viewer to select components and adjust the spacing.',
 front:'Active area 49.31 × 65.74 mm. The keyboard is illustrative. The edge profile shows the nominal assembled depth.',
 back:'Four USB pads behind the keyed probe guide. SW3 and the two LED windows are on this face.',
 open:'The battery and PCB occupy separate bays. The motor sits in the circular PCB opening and bonds to the lid.',
 board:'The shield of U1 is recessed into the carrier. U4 reaches the frame at the top edge.',
 link:'F1-B has a 5.10 mm free web. It changes height by 1.85 mm between J1 and the rear panel socket.',
 stack:'The stepped rib occupies the space above F1. The two independent slide switches are at the top.'
}
tabs('viewtabs',{inside:'Exploded',front:'Front',back:'Rear',open:'Interior',board:'PCBA',link:'Cable',stack:'Stack'}, id=>{
  const shots=(id==='front'?[id,'profile']:[id]).map(key=>{
    const img=new Image()
    img.src=data.photos[key]
    img.alt='P63 · '+key
    return img
  })
  $('picture').replaceChildren(...shots)
  $('caption').textContent=captions[id]
})
function table(id,headers,rows){
  const t=tag('table'),head=t.createTHead().insertRow(),body=t.createTBody()
  headers.forEach(h=>head.append(tag('th',h)))
  for(const r of rows){
    const tr=body.insertRow()
    for(const field of r){
      const td=tr.insertCell()
      if(/^C[0-9]{4,}$/.test(field)){
        const link=tag('a',field)
        link.target='_blank';link.rel='noopener noreferrer'
        link.href='https://jlcpcb.com/partdetail/'+field
        td.append(link)
      }else td.textContent=field
    }
  }
  $(id).replaceChildren(t)
}
function list(){
  const all=data[$('dataset').value]
  const term=$('query').value.trim().toLowerCase()
  const found=all.filter(r=>Object.values(r).join(' ').toLowerCase().includes(term))
  $('hits').textContent=found.length+' / '+all.length
  table('lookup',Object.keys(all[0]).map(k=>k.replaceAll('_',' ')),found.map(Object.values))
  $('lookup').scrollTo(0,0)
}
$('dataset').onchange=()=>{$('query').value='';list()}
$('query').oninput=list
list()
const fmt=v=>v.toFixed(2)
function shims(){
  const {elements}= $('gauge')
  if(![...elements].every(e=>e.checkValidity())){
    $('fitnote').textContent='Enter all dimensions in mm, to two decimal places.'
    $('aShim').textContent=$('bShim').textContent='—'
    $('stack').replaceChildren()
    return
  }
  const [glass,B,t,ic,core,flange,radio,base,cell,bow,dA,dB]=[...$('gauge').querySelectorAll('input')].map(e=>e.valueAsNumber)
  const lid=5.50-bow,F=B+t,A=dA-core+flange+t+.05
  const u1=F+dA-A
  const low=Math.max(-.10,t-base-.25)
  const high=Math.min(.35,t-base+.05,lid-.20-B-radio)
  const z=B+Math.max(low,Math.min(high,u1-B-radio))
  const b=z-B+dB
  const rows=[['Core',u1,lid-u1],['Radio',z+radio,lid-z-radio],
    ['Tallest IC',F+ic,lid-F-ic],['Inductors',F+1.55,lid-F-1.55],
    ['Guide to PCB',F,lid-1.50-F],['SW3 to rim plane',F+1.55,lid-F-1.55],
    ['Cell to panel tail',glass+.59,lid-.10-cell-glass-.59],
    ['Core to panel',glass,u1-core-glass]]
  const problems=[]
  if(A<0||b<0||A>.85||b>.85||core<=flange||radio<=base)problems.push('Check the fixture depths and package dimensions.')
  if(high<low)problems.push('No acceptable radio height for these inputs.')
  if(rows.some(r=>r[2]<0))problems.push('Interference predicted.')
  if(Math.abs(F-3.70)>.005||Math.abs(glass-1.4)>.005)problems.push('Recheck the F1 step, bearing contacts and USB reach.')
  if(rows[2][2]<.1999)problems.push('Less than 0.20 mm over the tallest IC.')
  if(cell>3||glass>1.55||glass<1.25)problems.push('The pack or front stack is outside the design envelope.')
  $('aShim').textContent=fmt(A)+' mm'
  $('bShim').textContent=high<low?'—':fmt(b)+' mm'
  $('fitnote').className=problems.length?'bad':''
  $('fitnote').textContent=problems.join(' ')||'These inputs fit the nominal shim range. Measure the actual corner heights before soldering.'
  table('stack',['Station','Z (mm)','Gap (mm)'],rows.map(([k,v,g])=>[k,fmt(v),fmt(g)]))
}
$('gauge').oninput=shims
$('gauge').onreset=()=>setTimeout(shims,0)
$('gauge').onsubmit=e=>e.preventDefault()
shims()
function probe(){
  const h=Number($('stroke').value)/100
  $('space').textContent=fmt(h)+' mm'
  table('pads',['Pad','Signal','Free mm','Stroke mm'],data.pads.map(r=>[
    r.contact,r.net,fmt(+r.free_projection),+r.stroke>=h?fmt(+r.stroke-h):'Open']))
}
$('stroke').oninput=probe
probe()
function bar(id,label,value,width){
  const row=tag('div'),meter=tag('i')
  row.className='bucket'
  meter.style.width=(100*Math.max(0,Math.min(1,width)))+'%'
  row.append(tag('span',value),document.createTextNode(label),meter)
  $(id).append(row)
}
const usd=n=>'$'+n.toFixed(2)
const totals={}
for(const r of data.cost)totals[r.group]=(totals[r.group]||0)+Number(r.pair_usd)
const sum=Object.values(totals).reduce((a,b)=>a+b,0)
$('total').append(tag('b',usd(sum)),tag('span',usd(sum/2)+' per device · shared probe head'))
for(const [k,v] of Object.entries(totals).sort((a,b)=>b[1]-a[1]))bar('groups',k,usd(v),v/sum)
table('breakdown',['Group','Item','Two devices','Basis'],data.cost.map(r=>[r.group,r.item,usd(+r.pair_usd),r.basis]))
const patches={centre:['Center',24.9,33.05],key:['Key surround',18.12,9.2],module:['Core',32.4,14.60],
 link:['Flex',25,43.60],cell:['Cell',25,58.30],port:['USB pads',46.20,24.27]}
const colors=[[17,46,75],[32,101,139],[43,177,158],[180,223,137],[255,224,132],[243,147,78],[215,70,74]]
const dims=[138,188]
const val=id=>$(id).valueAsNumber
const nodes={},grids=data.mesh.map(src=>{const m=new Image();m.src=src;return m})
function values(key){
  if(!nodes[key]){
    const bytes=Uint8Array.from(atob(data.maps[key].pixels),x=>x.charCodeAt(0))
    const reader=new DataView(bytes.buffer)
    nodes[key]=Int16Array.from({length:bytes.length/2},(_,j)=>reader.getInt16(j*2,true))
  }
  return nodes[key]
}
let patch='link'
function draw(id,key,force,scale,point){
  const [w,h]=dims, node=values(key)
  const target=$(id), view=target.getContext('2d')
  const canvas=tag('canvas')
  canvas.width=w;canvas.height=h
  const ctx=canvas.getContext('2d')
  const pixels=ctx.createImageData(w,h)
  node.forEach((raw,i)=>{
    if(raw===-32768)return
    const level=Math.min(6,Math.max(0,raw*force*.6/scale))
    const j=Math.min(5,Math.floor(level))
    for(let k=0;k<3;k++)pixels.data[4*i+k]=colors[j][k]+(level-j)*(colors[j+1][k]-colors[j][k])
    pixels.data[4*i+3]=255
  })
  ctx.putImageData(pixels,0,0)
  view.clearRect(0,0,target.width,target.height)
  view.drawImage(canvas,0,0,target.width,target.height)
  const g=grids[+(id==='pcb')]
  if($('grid').checked&&g.complete){
    view.globalAlpha=.30;view.drawImage(g,0,0,target.width,target.height);view.globalAlpha=1
  }
  if(point){
    const d=target.width/55
    view.strokeStyle='#ffffff';view.lineWidth=3;view.beginPath()
    view.arc(d*(point[1]+2.6),target.height*(point[2]+4.35)/74.8,d*(patch==='port'?5:6),0,Math.PI*2);view.stroke()
  }
  target.onpointermove=target.onpointerdown=e=>{
    const box=target.getBoundingClientRect(),x=Math.floor((e.clientX-box.left)/box.width*w),y=Math.floor((e.clientY-box.top)/box.height*h)
    if(x<0||x>=w||y<0||y>=h)return
    const v=node[x+y*w]
    $('hover').textContent=v===-32768?'Outside the modeled material':(id==='pcb'?'PCB':'Back')+' · X '+(x*55/(w-1)-2.6).toFixed(1)+' · Y '+(y*74.8/(h-1)-4.35).toFixed(1)+' mm · '+(v*.1*force).toFixed(1)+' µm'
  }
}
function study(){
  const pt=patches[patch],force=val('load')/100,free=$('free').checked
  const row=free?data.sensitivity.find(x=>x.load===patch&&x.scenario==='no supports'):data.nominal.find(x=>x.load===patch)
  const max=Math.max(100,Math.ceil(row.peak_mm*force*10)*100)
  const key='print-'+patch
  draw('lid',free?key+'-free':key,force,max,pt)
  draw('pcb',key+'-pcb',free?0:force,max,null)
  $('force').textContent=fmt(force)+' N'
  $('mid').textContent=max/2+' µm'
  $('max').textContent=max+' µm'
  $('peak').textContent=Math.round(row.peak_mm*1000*force)+' µm'
  $('peakB').textContent=Math.round(row.board_peak_mm*1000*force)+' µm'
  $('location').textContent=pt[0]+' · Ø'+(patch==='port'?10:12)+' mm at X '+fmt(pt[1])+' and Y '+fmt(pt[2])+' mm'
  const used=row.ratio*force
  $('used').textContent=(used*100).toFixed(1)+'% of gap at '+row.limiting
  $('usage').value=used*100
  $('local').textContent=Math.round(row.local_mm*1000*force)+' µm of local motion against '+Math.round(row.space_mm*1000)+' µm of nominal space. The check gives no credit for PCB movement.'
  $('reactions').replaceChildren()
  const loads=[...row.contacts_N,row.edge_N]
  loads.forEach((r,i)=>bar('reactions',['Post A','Post B','Post C','Perimeter'][i],(r*force).toFixed(3)+' N',r))
  $('caution').textContent=used>=1?'Predicted contact. Values beyond this point extrapolate the linear model.':
   row.deflection_ratio*force>.25?'Large deflection relative to thickness. Interpret this as a trend only.':'Linear estimate. Test with inert gauges, starting at 0.25 N.'
  $('hover').textContent='Inward deflection · rear view · positive toward screen'
}
tabs('patch',Object.fromEntries(['link','centre','key','module','cell','port'].map(k=>[k,patches[k][0]])),k=>{patch=k;study()})
for(const el of ['load','grid','free'])$(el).oninput=study
for(const grid of grids)grid.onload=study
for(const r of data.nominal)bar('bars',patches[r.load][0],Math.round(1000*r.peak_mm)+' µm',r.peak_mm/.18)
