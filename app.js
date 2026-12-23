'use strict';
const $ = selector => document.querySelector(selector);
const local = location.host === '127.0.0.1:8765';
const fmt = n => n.toLocaleString('en-US');
const clock = t => new Date(t).toTimeString().slice(0,8);
const colors = ['#326df6','#19bda2','#9266ed','#fac15e'];
const protocols = ['TCP','UDP','ICMP','Other'];
const columns = ['Time','Severity','Detection','Source IP','Destination IP','Evidence'];
let frames = [], frozen = null, expanded = false, rows = [], points = [];
let mode = 'Demo replay', statusText = 'Simulated traffic';
function add(frame,time) {
  const count = Object.values(frame.protocols).reduce((a,b)=>a+b,0);
  frames.push({...frame,count,time});
  if(frames.length>300) frames.shift();
}
function metric(name,value,unit,icon,color,values){
  const max = Math.max(...values,1);
  const path = values.map((v,i)=>[100*i/Math.max(1,values.length-1),32-29*v/max].join(',')).join(' ');
  return `<article style="--c:${color}"><div class="label"><svg viewBox="0 0 24 24"><path d="${icon}"/></svg>${name}</div>
  <div class="value">${value} <small>${unit}</small></div>
  <svg class="spark" viewBox="0 0 100 34" preserveAspectRatio="none" aria-hidden="true">
  <polygon points="0,34 ${path} 100,34" fill="${color}" opacity=".08"/>
  <polyline points="${path}" stroke="${color}" stroke-width="1.7" stroke-linejoin="round" fill="none"/></svg></article>`;
}
function chart(data){
  const w = $('#plot').clientWidth;
  if(!w) return;
  const top = Math.max(4,Math.ceil(Math.max(...data.map(f=>f.count))/20)*20);
  const x = i => 36+(w-57)*i/Math.max(1,data.length-1);
  const y = n => 164-154*n/top;
  let html = '<defs><linearGradient id="blue" x2="0" y2="1"><stop stop-color="#367aff" stop-opacity=".26"/><stop offset="1" stop-color="#367aff" stop-opacity=".015"/></linearGradient></defs>';
  for(let i=0;i<=4;i++){
    const a = top*i/4;
    html+=`<path d="M36 ${y(a)}H${w-19}" stroke="#dde5f0" stroke-dasharray="4 4"/><text x="27" y="${y(a)+4}" text-anchor="end">${a}</text>`;
  }
  const ticks = Math.min(data.length-1,w<460?3:6);
  for(let i=0;i<=ticks;i++){
    const j = Math.round((data.length-1)*i/(ticks||1));
    html+=`<text x="${x(j)}" y="190" text-anchor="middle">${clock(data[j].time)}</text>`;
  }
  points = data.map((f,i)=>[x(i),y(f.count),f]);
  const line = points.map(([a,b])=>a+','+b).join(' ');
  html+=`<polygon points="36,164 ${line} ${x(data.length-1)},164" fill="url(#blue)"/><polyline points="${line}" stroke="#326df6" stroke-width="2.3" stroke-linejoin="round" fill="none"/>`;
  points.forEach(([a,b,f],i)=>{
    if(f.alerts.length || i===points.length-1) html+=`<circle cx="${a}" cy="${b}" r="5" fill="${f.alerts.length?'#ef5863':'#326df6'}" stroke="white" stroke-width="2"/>`;
  });
  $('#graph').innerHTML = '<g font-size="11" fill="#718096">'+html+'</g>';
}
$('#plot').onpointermove = event=>{
  if(!points.length) return;
  const x = event.clientX-$('#plot').getBoundingClientRect().left;
  const [, ,f] = points.reduce((a,b)=>Math.abs(a[0]-x)<Math.abs(b[0]-x)?a:b);
  const tip = $('output');
  tip.textContent = clock(f.time)+' · '+f.count+' pkt/s · '+f.alerts.length+' alerts';
  tip.hidden = false;
  tip.style.left = Math.max(0,Math.min(x,$('#plot').clientWidth-tip.offsetWidth))+'px';
};
$('#plot').onpointerleave = ()=>$('output').hidden=true;
function render(){
  const data = (frozen||frames).slice(-Number($('#range').value));
  $('#mode').textContent = mode;
  $('#state').textContent = frozen?'Display paused · '+statusText:statusText;
  $('#summary').hidden = expanded;
  $('#more').hidden = expanded;
  $('h1').textContent = expanded?'Alert log':'Network overview';
  $('#feed h2').textContent = expanded?'Alerts · last '+$('#range').selectedOptions[0].textContent.slice(5):'Recent alerts';
  $('#overview').classList.toggle('active',!expanded);
  $('#alerts').classList.toggle('active',expanded);
  if(!data.length) return;
  const last = data.at(-1);
  const sum = fn => data.reduce((n,f)=>n+fn(f),0);
  const total = sum(f=>f.count);
  const series = fn => data.slice(-30).map(fn);
  $('#metrics').innerHTML =
    metric('Total packets',fmt(total),'','M12 2 2 7l10 5 10-5Z M2 12l10 5 10-5 M2 17l10 5 10-5',colors[0],series(f=>f.count))+
    metric('Packet rate',fmt(last.count),'pkt/s','M2 12h5l3-9 4 18 3-9h5','#0bac90',series(f=>f.count))+
    metric('Data volume',(sum(f=>f.size)/1e6).toFixed(2),'MB','M7 20V4m-4 4 4-4 4 4m6-4v16m-4-4 4 4 4-4',colors[2],series(f=>f.size))+
    metric('Threat alerts',sum(f=>f.alerts.length),'','M12 3 2 21h20L12 3ZM12 10v4m0 3v.2','#ed5062',series(f=>f.alerts.length));
  chart(data);
  let offset = 0;
  const segments = [];
  $('#protocols').innerHTML = protocols.map((p,i)=>{
    const pct = sum(f=>f.protocols[p]||0)*100/(total||1);
    if(pct) segments.push(colors[i]+' '+offset+'% '+(offset+pct)+'%');
    offset+=pct;
    return `<div><i style="background:${colors[i]}"></i>${p}<b>${pct.toFixed(1)}%</b></div>`;
  }).join('');
  $('#ring').style.background = total?'conic-gradient('+segments.join(',')+')':'#edf1f7';
  $('#ring strong').textContent = fmt(total);
  $('#model').textContent = 'Isolation Forest · '+(last.baseline===30?'Baseline ready':last.baseline+'/30 baseline samples');
  rows = data.reverse().flatMap(f=>f.alerts.map(a=>[clock(f.time),...a]))
    .filter(r=>!$('#filter').selectedIndex||r[1]===$('#filter').value);
  $('tbody').innerHTML = rows.slice(0,expanded?undefined:5).map(([time,level,title,src,dst],i)=>
    `<tr data-id="${i}"><td>${time}</td><td><span class="badge ${level}">${level}</span></td><td><button>${title}</button></td><td>${src}</td><td>${dst}</td><td>›</td></tr>`
  ).join('')||'<tr><td colspan="6">No matching alerts in this window.</td></tr>';
  $('#export').disabled=!rows.length;
}
function show(html){
  $('#detail').innerHTML = html;
  $('dialog').showModal();
}
$('tbody').onclick=e=>{
  const tr=e.target.closest('[data-id]');
  if(!tr) return;
  const [time,level,title,src,dst,detail]=rows[tr.dataset.id];
  show(`<span class="badge ${level}">${level}</span><h2>${title}</h2><p>${mode} · ${time}</p><p>${src} → ${dst}</p><p>${detail} in one second.</p>Review the source and compare with expected activity. An alert alone cannot confirm unauthorised access.`);
};
$('#guide').onclick=()=>show(`<h2>Local sensor setup</h2>
<p>The public demo loops a 90-second synthetic capture. All times show playback time. For your own data, clone <a href="https://github.com/Arijitcodes067/Sentinel-IDS" target="_blank" rel="noopener">the repository</a> and run these commands from its folder with Python 3.12.</p>
<pre>python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python sample.py
python sensor.py --pcap sample.pcap</pre>
<p>Open <b>http://127.0.0.1:8765</b>. For authorised live monitoring, replace the last command with the following, using your interface name and capture permissions.</p>
<pre>python sensor.py --interface en0</pre>
<p>Capture stays on your machine. Pause freezes the display only. CSV includes all matching alerts in the selected window.</p>`);
$('#overview').onclick=()=>{expanded=false; render()};
$('#alerts').onclick=$('#more').onclick=()=>{expanded=true; render(); window.scrollTo(0,0)};
$('#range').onchange=$('#filter').onchange=render;
window.onresize=render;
$('#pause').onclick=()=>{
  frozen=frozen?null:frames.slice();
  $('#pause').textContent=frozen?'▶　Resume':'Ⅱ　Pause';
  render();
};
$('#export').onclick=()=>{
  const csv=[columns,...rows].map(r=>r.map(s=>'"'+s.replaceAll('"','""')+'"').join(',')).join('\r\n');
  const a=document.createElement('a');
  a.href=URL.createObjectURL(new Blob([csv],{type:'text/csv'}));
  a.download='sentinel-'+mode.replaceAll(' ','-')+'.csv';
  a.click();
  setTimeout(()=>URL.revokeObjectURL(a.href),1000);
};
function connect(){
  const stream=new WebSocket('ws://127.0.0.1:8765/ws');
  stream.onmessage=({data})=>{
    const msg=JSON.parse(data);
    if(msg.history){
      mode=msg.mode;
      frames=[];
      msg.history.forEach((f,i)=>add(f,Date.now()-(msg.history.length-1-i)*1000));
    }
    if(msg.frame) add(msg.frame,Date.now());
    if(msg.status) statusText=msg.status;
    render();
  };
  stream.onclose=()=>{statusText='Disconnected · retrying';render();setTimeout(connect,3000)};
}
if(local){
  mode='Local sensor'; statusText='Connecting'; render(); connect();
}else{
  fetch('demo.json').then(r=>r.json()).then(sample=>{
    let i=48;
    for(let n=299;n>=0;n--) add(sample[i++%sample.length],Date.now()-n*1000);
    render();
    setInterval(()=>{add(sample[i++%sample.length],Date.now());if(!frozen)render()},1000);
  }).catch(()=>{$('#state').textContent='Demo unavailable · reload the page'});
}
