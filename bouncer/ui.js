const $=id=>document.getElementById(id),drawn={};
const units=n=>n==null?'':n.toLocaleString(),words=s=>{s=s.replaceAll('_',' ');return s[0].toUpperCase()+s.slice(1)};
// Strings become text nodes, never HTML: agent names and log values are untrusted.
function el(tag,cls,...kids){const e=document.createElement(tag);e.className=cls;e.append(...kids);return e}
// Redraw only on change, so focus and text selection survive polling.
function draw(id,list,make,empty){const key=JSON.stringify(list);if(drawn[id]===key)return;drawn[id]=key;const held=$(id).contains(document.activeElement);$(id).replaceChildren(...(list.length?list.map(make):[el('li','muted',empty)]));if(held){const h=$(id).closest('section').querySelector('h2');h.tabIndex=-1;h.focus()}}
function sealed(id,r){$(id).textContent=r.intact?'Record check passed: none of the gateway’s '+r.checked+' records changed after they were written':'Warning: the gateway’s records were changed after they were written';$(id).className=r.intact?'muted small':'stop'}
