/* Shared by brief.html and brief-appendix.html: the sample conversation, SVG helpers and the circuit board drawing. */
/* One conversation, encrypted with crypto_box under throwaway keys, drives every figure. */
const THREAD = [
 {
  "to": "Bob",
  "text": "The audit is real. I have copies.",
  "env": "OSM:MSG:Qm9i:LxyurR7jLZUQKaytsVlpuNmGGg+bAi6LKCdsJgbj2Zfd+GWItBLLEWFEkIWi3+hCN0ssjoyalMoUg/7pn16NjZdpdgtIg9vWbw=="
 },
 {
  "to": "Ana",
  "text": "Keep them off your phone. Thursday?",
  "env": "OSM:MSG:QW5h:pcdmtu/U8t+pGafZaqcCN1MQPRwESUmJt2D8joyx1NIkTUoMvDyataidpvZTFASgKahbBinnCd6hCSRMYdY+ALyasLMcn0nm75d/"
 },
 {
  "to": "Bob",
  "text": "Let's meet secretly at the library.",
  "env": "OSM:MSG:Qm9i:ar9hAvqh0NRc11WLe0eX8wx1nT5c2+f48/s9ILdRYazK1p51HDzU+iC0h2RGT/Kdhxo03Hqnu80JT4DHHb8S6B14Usus6HomUEbb"
 },
 {
  "to": "Ana",
  "text": "See you there.",
  "env": "OSM:MSG:QW5h:AK7UG1VH/cV6G0fpq/SXzPZqwNzpe+a5ux/USU8epA0aPlWYN/cOmw2ev7LLck8LezhDM1Qh"
 }
];
const css = v => getComputedStyle(document.documentElement).getPropertyValue(v).trim();
const INK=css("--ink"), MID=css("--mid"), RULE=css("--rule"), SECRET=css("--secret"), BAD=css("--bad"), W="#fff";
for (const m of THREAD) if (atob(m.env.split(":")[3]).length !== 40 + m.text.length) throw new Error("envelope and message disagree: " + m.text);
const esc = s => String(s).replace(/&/g,"&amp;").replace(/</g,"&lt;");
const T = (x,y,s,size,cls="",extra="") => `<text x="${x}" y="${y}" font-size="${size}" class="${cls}" ${extra}>${esc(s)}</text>`;
const R = (x,y,w,h,fill,rx=0,extra="") => `<rect x="${x}" y="${y}" width="${w}" height="${h}" rx="${rx}" fill="${fill}" ${extra}/>`;
const P = (d,stroke=INK,w=4,extra="") => `<path d="${d}" fill="none" stroke="${stroke}" stroke-width="${w}" ${extra}/>`;
const MA='text-anchor="middle"', fill=c=>`style="fill:${c}"`;
/* The message shown inside the chips, broken to fit a narrow box. */
const WORDS = ["Let's meet","secretly at","the library."];
if (WORDS.join(" ")!==THREAD[2].text) throw new Error("WORDS and the conversation disagree");
const secret = (x,y,size,lead,cls="",extra="") => WORDS.map((l,i)=>T(x,y+i*lead,l,size,cls,extra)).join("");
/* Ciphertext is always dark type on a white label. */
const cipher = (x,y,lines,size=24,lead=30) => R(x-8,y-size,Math.max(...lines.map(l=>l.length))*size*.6+16,(lines.length-1)*lead+size*1.42,W,6)+lines.map((l,i)=>T(x,y+i*lead,l,size,"m")).join("");
/* The lower edge of the phone, above the board. */
const phone = () => `<path d="M60 78 H${BW-60} V176 A40 40 0 0 1 ${BW-100} 216 H100 A40 40 0 0 1 60 176 Z" fill="${BAD}"/>`+P(`M60 78 V176 A40 40 0 0 0 100 216 H${BW-100} A40 40 0 0 0 ${BW-60} 176 V78`,INK,5);
const waves = () => [26,48,70].map(r=>P(`M${229-r} ${BY-14} A${r} ${r} 0 0 1 ${229+r} ${BY-14}`,INK,5)).join("");
/* Bluetooth rune, h tall, centred on x,y. */
const bt = (x,y,h,w,stroke=INK) => P(`M${x-h*.27} ${y-h*.25} L${x+h*.27} ${y+h*.25} L${x} ${y+h/2} V${y-h/2} L${x+h*.27} ${y-h*.25} L${x-h*.27} ${y+h*.25}`,stroke,w,'stroke-linejoin="round" stroke-linecap="round"');


/* The planned board, drawn unlocked or locked with its top edge at BY. */
const BW=650, BY=330, BH=960;
function board(locked){
    const ct=THREAD[2].env.split(":")[3], part=locked?BAD:SECRET, wire=locked?INK:SECRET, lbl=locked?"":fill(W), y=v=>BY+v;
    let o=R(0,BY,BW,BH,locked?BAD:W,40,`stroke="${INK}" stroke-width="5"`);
    for(const [a,b] of [[38,38],[BW-38,38],[38,BH-38],[BW-38,BH-38]]) o+=`<circle cx="${a}" cy="${y(b)}" r="13" fill="${W}" stroke="${INK}" stroke-width="4"/>`;
    // traces first
    for(let i=0;i<4;i++) o+=P(`M${178+i*16} ${y(330)} V${y(392)} L${218+i*16} ${y(432)} V${y(470)}`,INK,4);
    for(let i=0;i<4;i++) o+=P(`M190 ${y(560+i*18)} H${140-i*16} L${120-i*16} ${y(580+i*18)} V${y(740)}`,INK,4);
    for(let i=0;i<7;i++) o+=P(`M420 ${y(510+i*18)} H${BW-60}`,wire,5);
    for(let i=0;i<3;i++) o+=P(`M${330+i*18} ${y(700)} V${y(752-i*18)} L${366+i*18} ${y(788-i*18)} H472`,wire,5);
    // radio module with board antenna
    const rx=84, ry=y(34);
    o+=R(rx,ry,290,300,BAD,8,`stroke="${INK}" stroke-width="5"`);
    o+=P(`M${rx+30} ${ry+84} V${ry+24} H${rx+62} V${ry+66} H${rx+94} V${ry+24} H${rx+126} V${ry+66} H${rx+158} V${ry+24} H${rx+190} V${ry+66} H${rx+222} V${ry+24} H${rx+258}`,INK,7);
    o+=R(rx+18,ry+104,254,178,BAD,5,`stroke="${INK}" stroke-width="3.5"`)+T(rx+36,ry+144,"Radio",31,"b");
    if(!locked) o+=cipher(rx+37,ry+186,[0,1,2].map(i=>ct.slice(i*15,i*15+15)));
    // application processor
    const ax=190, ay=y(470), as=230;
    for(let i=0;i<11;i++){const q=18+i*18.6; o+=R(ax+q,ay-15,8,15,INK)+R(ax+q,ay+as,8,15,INK)+R(ax-15,ay+q,15,8,INK)+R(ax+as,ay+q,15,8,INK);}
    o+=R(ax,ay,as,as,part,6,`stroke="${INK}" stroke-width="5"`)+T(ax+20,ay+46,"Application",31,"b",lbl)+T(ax+20,ay+82,"processor",31,"b",lbl);
    if(!locked) o+=secret(ax+20,ay+130,30,34,"",lbl);
    // display connector and ribbon leaving the board
    o+=R(BW-66,y(486),30,160,part,4,`stroke="${INK}" stroke-width="4"`)+T(BW-36,y(458),"Touchscreen",31,"b",'text-anchor="end"');
    // flash
    for(let i=0;i<4;i++) o+=R(68+i*34,y(726),13,14,INK)+R(68+i*34,y(872),13,14,INK);
    o+=R(52,y(740),166,132,BAD,5,`stroke="${INK}" stroke-width="5"`)+T(68,y(778),"Flash",31,"b")+cipher(70,y(818),[0,1].map(i=>ct.slice(40+i*9,49+i*9)));
    // secure element, ringed in white so that it stands out on the locked board
    const sx=476, sy=y(724), ss=74;
    if(locked) o+=R(sx-26,sy-26,ss+52,ss+52,W,14);
    for(let i=0;i<4;i++){const q=8+i*16.5; o+=R(sx+q,sy-9,8,9,INK)+R(sx+q,sy+ss,8,9,INK)+R(sx-9,sy+q,9,8,INK)+R(sx+ss,sy+q,9,8,INK);}
    return o+R(sx,sy,ss,ss,SECRET,4,`stroke="${INK}" stroke-width="5"`)+T(sx+ss/2,sy+ss+(locked?58:48),"Secure element",31,"b",MA);
}
