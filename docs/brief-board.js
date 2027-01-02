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
const INK="#15181b", MID="#5d646b", RULE="#c9cdd1", GREY="#cfd1d3", HOT="#ff6a1a", W="#fff";
for (const m of THREAD) if (atob(m.env.split(":")[3]).length !== 40 + m.text.length) throw new Error("envelope and message disagree: " + m.text);
const esc = s => String(s).replace(/&/g,"&amp;").replace(/</g,"&lt;");
const T = (x,y,s,size,cls="",extra="") => `<text x="${x}" y="${y}" font-size="${size}" class="${cls}" ${extra}>${esc(s)}</text>`;
const R = (x,y,w,h,fill,rx=0,extra="") => `<rect x="${x}" y="${y}" width="${w}" height="${h}" rx="${rx}" fill="${fill}" ${extra}/>`;
const P = (d,stroke=INK,w=4,extra="") => `<path d="${d}" fill="none" stroke="${stroke}" stroke-width="${w}" ${extra}/>`;
const MA='text-anchor="middle"', fill=c=>`style="fill:${c}"`;
/* The message shown inside the chips, broken to fit a narrow box. */
const SECRET = ["Let's meet","secretly at","the library."];
if (SECRET.join(" ")!==THREAD[2].text) throw new Error("SECRET and the conversation disagree");
const secret = (x,y,size,lead,cls="",extra="") => SECRET.map((l,i)=>T(x,y+i*lead,l,size,cls,extra)).join("");
/* Bluetooth rune, h tall, centred on x,y. */
const bt = (x,y,h,w,stroke=INK) => P(`M${x-h*.27} ${y-h*.25} L${x+h*.27} ${y+h*.25} L${x} ${y+h/2} V${y-h/2} L${x+h*.27} ${y-h*.25} L${x-h*.27} ${y+h*.25}`,stroke,w,'stroke-linejoin="round" stroke-linecap="round"');


/* The planned board, drawn unlocked or locked with its top edge at BY. */
const BW=650, BY=330, BH=960;
function board(x,locked){
    const msg=THREAD[2], ct=msg.env.split(":")[3];
    const g=c=>locked?GREY:c, line=locked?"#71777c":INK, wire=locked?"#8b9196":INK, hotw=locked?"#8b9196":HOT;
    let o=R(x,BY,BW,BH,locked?GREY:W,40,`stroke="${INK}" stroke-width="5"`);
    for(const [a,b] of [[38,38],[BW-38,38],[38,BH-38],[BW-38,BH-38]]) o+=`<circle cx="${x+a}" cy="${BY+b}" r="13" fill="${locked?GREY:W}" stroke="${line}" stroke-width="4"/>`;
    const px=v=>x+v, py=v=>BY+v;
    // traces first
    for(let i=0;i<4;i++) o+=P(`M${px(178+i*16)} ${py(330)} V${py(392+(3-i)*0)} L${px(218+i*16)} ${py(432)} V${py(470)}`,wire,4);
    for(let i=0;i<4;i++) o+=P(`M${px(190)} ${py(560+i*18)} H${px(140-i*16)} L${px(120-i*16)} ${py(580+i*18)} V${py(740)}`,wire,4);
    for(let i=0;i<7;i++) o+=P(`M${px(420)} ${py(510+i*18)} H${px(BW-60)}`,hotw,5);
    for(let i=0;i<3;i++) o+=P(`M${px(330+i*18)} ${py(700)} V${py(752-i*18)} L${px(366+i*18)} ${py(788-i*18)} H${px(472)}`,hotw,5);
    // radio module with board antenna
    const rx=px(84), ry=py(34);
    o+=R(rx,ry,290,300,GREY,8,`stroke="${line}" stroke-width="5"`);
    o+=P(`M${rx+30} ${ry+84} V${ry+24} H${rx+62} V${ry+66} H${rx+94} V${ry+24} H${rx+126} V${ry+66} H${rx+158} V${ry+24} H${rx+190} V${ry+66} H${rx+222} V${ry+24} H${rx+258}`,line,7);
    o+=R(rx+18,ry+104,254,178,GREY,5,`stroke="${line}" stroke-width="3.5"`)+T(rx+36,ry+146,"Radio",31,"b");
    if(!locked) for(let i=0;i<3;i++) o+=T(rx+36,ry+186+i*32,ct.slice(i*15,i*15+15),24,"m");
    // application processor
    const ax=px(190), ay=py(470), as=230;
    for(let i=0;i<11;i++){const q=18+i*18.6; o+=R(ax+q,ay-15,8,15,line)+R(ax+q,ay+as,8,15,line)+R(ax-15,ay+q,15,8,line)+R(ax+as,ay+q,15,8,line);}
    o+=R(ax,ay,as,as,g(HOT),6,`stroke="${line}" stroke-width="5"`)+T(ax+20,ay+46,"Application",31,"b")+T(ax+20,ay+82,"processor",31,"b");
    if(!locked) o+=secret(ax+20,ay+130,30,34);
    // display connector and ribbon leaving the board
    o+=R(px(BW-66),py(486),30,160,g(HOT),4,`stroke="${line}" stroke-width="4"`);
    o+=T(px(BW-36),py(458),"Touchscreen",31,"b",'text-anchor="end"');
    // flash
    for(let i=0;i<4;i++) o+=R(px(68+i*34),py(726),13,14,line)+R(px(68+i*34),py(872),13,14,line);
    o+=R(px(52),py(740),166,132,g(W),5,`stroke="${line}" stroke-width="5"`)+T(px(68),py(782),"Flash",31,"b");
    for(let i=0;i<2;i++) o+=T(px(68),py(820+i*30),ct.slice(40+i*9,49+i*9),24,"m");
    // secure element
    const sx=px(476), sy=py(724), ss=74;
    for(let i=0;i<4;i++){const q=8+i*16.5; o+=R(sx+q,sy-9,8,9,INK)+R(sx+q,sy+ss,8,9,INK)+R(sx-9,sy+q,9,8,INK)+R(sx+ss,sy+q,9,8,INK);}
    o+=R(sx,sy,ss,ss,HOT,4,`stroke="${INK}" stroke-width="5"`);
    o+=T(sx+ss/2,sy+ss+48,"Secure element",31,"b",MA);
    return o;
  }
