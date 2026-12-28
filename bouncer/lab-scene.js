// The picture. Drawn once, then moved by `paint(scene)`, which only depends on stored events.
const NS='http://www.w3.org/2000/svg',$=id=>document.getElementById(id);
function h(tag,props,...kids){const e=document.createElement(tag);for(const[k,v]of Object.entries(props||{})){if(v==null||v===false)continue;if(k.startsWith('on'))e[k]=v;else if(k==='cls')e.className=v;else if(k in e&&k!=='list'&&typeof v!=='string')e[k]=v;else e.setAttribute(k,v===true?'':v)}e.append(...kids.flat(3).filter(x=>x!=null&&x!==false));return e}
const ICONS={ok:'M4 13l5 5L20 6',no:'M6 6l12 12M18 6 6 18',wait:'M12 7v5l3 2M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18',info:'M12 11v6M12 7v.01M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18',menu:'M4 7h16M4 12h16M4 17h16',play:'M8 5l11 7-11 7z',pause:'M8 5v14M16 5v14',back:'M15 5l-7 7 7 7',next:'M9 5l7 7-7 7',again:'M4 12a8 8 0 1 0 3-6M4 4v5h5',cut:'M5 5l14 14M9 7a2 2 0 1 1-4 0 2 2 0 0 1 4 0M9 17a2 2 0 1 1-4 0 2 2 0 0 1 4 0M19 5 9 15'};
const fill=(e,...kids)=>e.replaceChildren(...kids.flat(3).filter(x=>x!=null&&x!==false));
function ic(name){const s=document.createElementNS(NS,'svg');s.setAttribute('viewBox','0 0 24 24');s.setAttribute('class','ic');s.setAttribute('aria-hidden','true');const p=document.createElementNS(NS,'path');p.setAttribute('d',ICONS[name]);s.append(p);return s}
const TONE={blue:'info',green:'ok',red:'no',amber:'wait',purple:'cut'};
// One flat picture on the front of each kind of tool.
const FRONT={'Shipment API':'M4 8l8-4 8 4v8l-8 4-8-4zM4 8l8 4 8-4M12 12v8','Customer outbox':'M3 6h18v12H3zM3 7l9 7 9-7','Local outbox':'M3 6h18v12H3zM3 7l9 7 9-7','Customer records':'M8 11a3 3 0 1 0 0-6 3 3 0 0 0 0 6M2 19c0-4 12-4 12 0M16 11a3 3 0 1 0 0-5M17 14c3 0 5 2 5 5','Clinic records':'M5 3h14v18H5zM12 7v6M9 10h6M9 17h6','Refund ledger':'M6 3h12v18l-3-2-3 2-3-2-3 2zM9 8h6M9 12h6','Payments':'M3 6h18v12H3zM3 10h18M7 15h4','Treasury account':'M3 9l9-5 9 5zM5 9v8M10 9v8M14 9v8M19 9v8M3 19h18','Order book':'M3 5h3l3 10h9l3-7H7M10 19h.01M17 19h.01','Supplier invoices':'M6 3h12v18H6zM9 8h6M9 12h6M9 16h3','Calendar':'M4 6h16v14H4zM4 10h16M8 3v4M16 3v4','Deployments':'M12 20V6M6 11l6-6 6 6M5 21h14','Model provider':'M7 7h10v10H7zM10 3v4M14 3v4M10 17v4M14 17v4M3 10h4M3 14h4M17 10h4M17 14h4','Render API':'M3 6h13v12H3zM16 10l5-3v10l-5-3','Reports API':'M4 20V4M4 20h16M8 16v-4M12 16V8M16 16v-6','Local job':'M4 5h16v14H4zM7 9l3 3-3 3M12 15h5'};
const WIDE={box:'0 0 960 700',company:[114,532],agent:[318,430],gate:[538,320],tool:[786,196],policy:[378,150],reviewer:[752,402],log:[500,546]};
const SLIM={box:'0 0 560 520',company:[-400,-400],agent:[112,352],gate:[292,262],tool:[446,150],policy:[124,120],reviewer:[458,356],log:[290,436]};
let AT=WIDE;
const pt=(c,u,v,z=0)=>[c[0]+u+v,c[1]+(u-v)/2-z];
const poly=(points,fill,cls='o')=>`<polygon points="${points.map(p=>p.map(n=>n.toFixed(1)).join()).join(' ')}" fill="${fill}" class="${cls}"/>`;
function block(c,w,d,t,[top,left,right],z=0,shadow=true){const a=w/2,b=d/2,P=(u,v,y)=>pt(c,u,v,y+z);
return(shadow?poly([P(-a+6,-b-6,0),P(a+8,-b-6,0),P(a+8,b,0),P(-a+6,b,0)],'#221e1a24',''):'')+poly([P(-a,-b,0),P(a,-b,0),P(a,-b,t),P(-a,-b,t)],left)+poly([P(a,-b,0),P(a,b,0),P(a,b,t),P(a,-b,t)],right)+poly([P(-a,-b,t),P(a,-b,t),P(a,b,t),P(-a,b,t)],top)}
const line=(points,extra='')=>`<polyline points="${points.map(p=>p.join()).join(' ')}" fill="none" class="o" ${extra}/>`;
const SAND=['#fff8ea','#eadfc9','#dccfb5'],SKY=['#dbe8fb','#b9d0f3','#9dbbe8'],MINT=['#dcefdc','#b7dcbd','#9ccba6'],PEACH=['#fbe0cb','#f2c3a2','#e6ac85'],LILAC=['#ebe1f8','#d2c0ee','#bda6e2'],BUTTER=['#fdf0c6','#f4dc93','#e6c870'];
function drawing(){const c=AT,g=c.gate,parts={};
const plate=(at,colours,w=96)=>block(at,w,w,8,colours);
// company: two floors with windows
let b=c.company,s=plate(b,SAND)+block(b,52,52,54,PEACH,8,false);for(const z of[22,40])for(const u of[-14,2]){s+=poly([pt(b,u,-26,z),pt(b,u+10,-26,z),pt(b,u+10,-26,z+10),pt(b,u,-26,z+10)],'#fffdf8');s+=poly([pt(b,26,u,z),pt(b,26,u+10,z),pt(b,26,u+10,z+10),pt(b,26,u,z+10)],'#fffdf8')}parts.company=s;
// agent: a small desk robot
b=c.agent;s=plate(b,SAND)+block(b,46,34,30,SKY,8,false)+block([b[0],b[1]-42],38,28,24,SKY,0,false);const eye=(u)=>{const[x,y]=pt([b[0],b[1]-42],u,-14,13);return`<circle cx="${x}" cy="${y}" r="3.4" fill="#221e1a"/>`};const[ax,ay]=pt([b[0],b[1]-42],0,0,24);s+=eye(-9)+eye(8)+line([[ax,ay],[ax,ay-14]])+`<circle cx="${ax}" cy="${ay-18}" r="4.5" fill="#f4dc93" class="o"/>`;parts.agent=s;
// gate: booth, post, striped arm; the tool password lives in the booth
b=g;const post=pt(b,-46,0),far=pt(b,46,0),hinge=pt(b,-34,-2,40),tip=pt(b,46,-2,40);
s=block(b,128,56,7,SAND)+block(far,14,14,44,BUTTER,7,false);
const arm=[0,1,2,3,4].map(i=>{const at=k=>[hinge[0]+(tip[0]-hinge[0])*k/5,hinge[1]+(tip[1]-hinge[1])*k/5];const p=at(i),q=at(i+1);return poly([[p[0],p[1]-5],[q[0],q[1]-5],[q[0],q[1]+5],[p[0],p[1]+5]],i%2?'#fffdf8':'#e2574c')}).join('');
s+=`<g id="arm" style="transform-origin:${hinge[0]}px ${hinge[1]}px">${arm}</g>`+block(post,34,34,66,BUTTER,7,false);const[lx,ly]=pt(post,0,0,73);s+=`<path d="M${lx-9} ${ly}a9 9 0 0 1 18 0z" id="lamp" fill="#fffdf8" class="o"/>`;
const[kx,ky]=pt(post,-4,-17,34);s+=`<g id="gatekey" transform="translate(${kx} ${ky})"><circle r="6" fill="#fffdf8" class="o"/><path d="M5 3l13 7M13 7l-2 5M17 9l-2 4" class="o" fill="none"/></g>`;parts.gate=s;
// policy: a rule book
b=c.policy;s=plate(b,SAND)+block(b,60,46,9,LILAC,8,false)+block([b[0],b[1]-17],60,46,9,['#fffdf8','#eee6d6','#ddd3c0'],0,false);for(const v of[-10,0,10])s+=line([pt([b[0],b[1]-26],-20,v),pt([b[0],b[1]-26],v?20:8,v)]);parts.policy=s;
// reviewer: a person with a stamp
b=c.reviewer;s=plate(b,SAND);s+=`<path d="M${b[0]-20} ${b[1]-10}v-22a20 17 0 0 1 40 0v22a20 9 0 0 1-40 0z" fill="#f2c3a2" class="o"/><circle cx="${b[0]}" cy="${b[1]-62}" r="15" fill="#fdf0c6" class="o"/><path d="M${b[0]-15} ${b[1]-64}a15 15 0 0 1 30-2q-14 2-20-7-2 8-10 9z" fill="#5c4330" class="o"/>`+block([b[0]+30,b[1]+8],16,16,14,MINT,8,false);parts.reviewer=s;
// tool: a cabinet with a sign that says what it is
b=c.tool;s=plate(b,SAND,108)+block(b,70,58,60,MINT,8,false);const sign=pt(b,0,-29,38);s+=`<g transform="matrix(1 .5 0 1 ${sign[0]} ${sign[1]})"><rect x="-24" y="-24" width="48" height="42" rx="5" fill="#fffdf8" class="o"/><path id="front" transform="translate(-14.4 -18) scale(1.2)" fill="none" class="o" stroke-width="1.6"/></g>`;parts.tool=s;
// log: sealed pages
b=c.log;s=plate(b,SAND,84);for(let i=0;i<3;i++)s+=block([b[0],b[1]-8-i*9],46,38,7,i%2?['#fffdf8','#eee6d6','#ddd3c0']:BUTTER,0,false);parts.log=s;
let grid='';for(let x=-4000;x<2400;x+=44)grid+=`<path d="M${x} 1200l3200 -1600M${x} -400l3200 1600"/>`; // wider than the box, so it fills any shape
const wire=(id,p,q)=>`<line id="w-${id}" class="wire" x1="${p[0]}" y1="${p[1]}" x2="${q[0]}" y2="${q[1]}"/>`;
const label=(id,at,dy)=>`<text id="l-${id}" x="${at[0]}" y="${at[1]+dy}"></text><text class="sub" id="s-${id}" x="${at[0]}" y="${at[1]+dy+18}"></text>`;
const ring=(id,at,w=62)=>poly([pt(at,-w,-w),pt(at,w,-w),pt(at,w,w),pt(at,-w,w)],'none','ring" id="r-'+id);
const node=(id,dy,w)=>`<g class="node" id="n-${id}">${ring(id,c[id],w)}${parts[id]}${label(id,c[id],dy)}</g>`;
return`<g stroke="#e9e0cf" stroke-width="1" fill="none">${grid}</g>`+wire('ask',c.company,c.agent)+wire('go',c.agent,g)+wire('run',g,c.tool)+wire('rule',g,c.policy)+wire('person',g,c.reviewer)+wire('log',g,c.log)+wire('bare',c.agent,c.tool)+node('policy',70)+node('tool',76,66)+node('company',70)+node('gate',66,0)+node('agent',70)+node('reviewer',70)+node('log',62,54)+`<g id="packet" class="node" style="opacity:0"><rect rx="9" height="32" y="-16" class="o"/><text y="5"></text></g>`}
function setUpScene(){const slim=matchMedia('(max-width:900px)');const svg=document.createElementNS(NS,'svg');svg.setAttribute('aria-hidden','true');svg.id='drawing';
const put=()=>{AT=slim.matches?SLIM:WIDE;svg.setAttribute('viewBox',AT.box);svg.innerHTML=drawing()};put();slim.addEventListener('change',()=>{put();window.repaint&&repaint()});
$('scene').append(svg,h('ul',{cls:'counts',id:'counts'}),h('div',{cls:'side',id:'side',hidden:true}),h('p',{cls:'caption',id:'caption'}),h('div',{cls:'shelf',id:'shelf',tabindex:0,role:'region','aria-label':'What the destination holds'}))}
const write=(id,text)=>{const e=$(id);if(e.textContent!==(text||''))e.textContent=text||''};
function paint(s,still){const svg=$('drawing');svg.classList.toggle('still',!!still);const on=(id,yes)=>$('n-'+id).classList.toggle('away',!yes);
on('gate',s.gate);on('policy',s.gate);on('log',s.gate);on('reviewer',s.reviewer);on('company',true);
$('w-bare').style.opacity=s.gate?0:1;$('w-ask').style.opacity=AT===SLIM?0:1;for(const w of['go','run','rule','log'])$('w-'+w).style.opacity=s.gate?1:0;$('w-person').style.opacity=s.reviewer?1:0;
for(const w of['go','run','rule','person'])$('w-'+w).classList.toggle('on',s.wires.includes(w));$('w-bare').classList.toggle('on',s.wires.includes('bare'));
for(const n of['company','agent','policy','reviewer','tool','log'])$('r-'+n).setAttribute('class','ring '+(s.rings[n]?'on '+s.rings[n]:''));
for(const[id,[name,sub]]of Object.entries(s.names)){write('l-'+id,name);write('s-'+id,AT===SLIM?'':sub)}
$('front').setAttribute('d',FRONT[s.names.tool[0]]||FRONT['Local job']);$('arm').style.transform=s.open?'rotate(-68deg)':'none';
$('lamp').setAttribute('fill',{green:'#7cc98f',red:'#e2574c',amber:'#f0b63c',blue:'#8fb2f0'}[s.lamp]||'#fffdf8');
const p=$('packet'),spot=s.packet&&{agent:pt(AT.agent,0,64),gate:[AT.gate[0]-72,AT.gate[1]+30],reviewer:[AT.reviewer[0],AT.reviewer[1]+34],tool:pt(AT.tool,0,-66,14),door:pt(AT.gate,0,60,10)}[s.packet.at];
if(!spot){p.style.opacity=0;return}
const text=p.querySelector('text');if(text.textContent!==s.packet.label)text.textContent=s.packet.label;const w=Math.max(60,text.getComputedTextLength()+24),r=p.querySelector('rect');r.setAttribute('width',w);r.setAttribute('x',-w/2);
const[,,W]=AT.box.split(' ').map(Number),x=Math.min(W-w/2-6,Math.max(w/2+6,spot[0]));p.setAttribute('class','node '+s.packet.tone);r.setAttribute('class','o '+s.packet.tone);if(p.style.opacity!=='1'){p.style.transition='none';p.style.transform=`translate(${x}px,${spot[1]}px)`;p.getBoundingClientRect();p.style.transition=''} // appear in place, do not fly in
p.style.transform=`translate(${x}px,${spot[1]}px)`;p.style.opacity=1}
