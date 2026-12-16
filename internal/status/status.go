// Package status serves a human-readable snapshot of the live sessions next
// to /metrics: a JSON endpoint and a small self-contained HTML page that
// polls it, so an operator can see who is connected, their throughput, RTT
// and loss at a glance without a metrics stack.
package status

import (
	"encoding/json"
	"net/http"
	"time"
)

// Snapshot is one reading of a process's sessions.
type Snapshot struct {
	NodeID        string       `json:"node_id"`
	Role          string       `json:"role"` // "node" or "client"
	Version       string       `json:"version"`
	UptimeSeconds float64      `json:"uptime_seconds"`
	Now           int64        `json:"now_ms"` // wall clock, for client-side rate math
	Sessions      []Peer       `json:"sessions"`
	Rejects       []RejectStat `json:"rejects,omitempty"` // handshake rejects by reason (node only)
}

// RejectStat is the count of rejected handshakes for one reason, summed across
// transports, so a failing client is visible without logs.
type RejectStat struct {
	Reason string `json:"reason"`
	Count  uint64 `json:"count"`
}

// Peer is one session's live counters. Byte/packet counts are cumulative; the
// page turns byte deltas between polls into a throughput rate.
type Peer struct {
	Name       string  `json:"name"`
	Transport  string  `json:"transport"`
	AgeSeconds float64 `json:"age_seconds"`
	RxBytes    uint64  `json:"rx_bytes"`
	TxBytes    uint64  `json:"tx_bytes"`
	RxPackets  uint64  `json:"rx_packets"`
	TxPackets  uint64  `json:"tx_packets"`
	RTTMillis  float64 `json:"rtt_ms"`
	Lost       uint64  `json:"lost"`
	Invalid    uint64  `json:"invalid"`
	Replayed   uint64  `json:"replayed"`
	// Rekey.
	KeyAgeSeconds float64 `json:"key_age_seconds"`
	Generation    uint64  `json:"generation"`
	Rekeying      bool    `json:"rekeying"`
}

// JSON serves the snapshot as application/json. provider is called per request
// and must be safe for concurrent use.
func JSON(provider func() Snapshot) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		snap := provider()
		snap.Now = time.Now().UnixMilli()
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_ = json.NewEncoder(w).Encode(snap)
	})
}

// Page serves the HTML dashboard. It fetches status.json (relative to its own
// path) every two seconds and computes per-peer throughput from byte deltas.
func Page() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(pageHTML))
	})
}

const pageHTML = `<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>marevo status</title>
<style>
:root{color-scheme:dark}
body{margin:0;background:#0d1117;color:#c9d1d9;font:14px/1.5 ui-monospace,SFMono-Regular,Menlo,monospace}
header{padding:14px 20px;border-bottom:1px solid #21262d;display:flex;gap:18px;align-items:baseline;flex-wrap:wrap}
h1{font-size:15px;margin:0;color:#58a6ff;font-weight:600}
.meta{color:#8b949e}
.dot{display:inline-block;width:8px;height:8px;border-radius:50%;background:#3fb950;margin-right:6px;vertical-align:middle}
.stale .dot{background:#d29922}
table{width:100%;border-collapse:collapse}
th,td{text-align:right;padding:8px 14px;border-bottom:1px solid #161b22;white-space:nowrap}
th{color:#8b949e;font-weight:600;position:sticky;top:0;background:#0d1117;cursor:default}
td:first-child,th:first-child{text-align:left}
tbody tr:hover{background:#161b22}
.num{font-variant-numeric:tabular-nums}
.warn{color:#d29922}.bad{color:#f85149}.ok{color:#3fb950}
.empty{padding:40px;text-align:center;color:#8b949e}
footer{padding:10px 20px;color:#6e7681;border-top:1px solid #21262d}
</style></head>
<body>
<header>
  <h1>marevo</h1>
  <span class="meta"><span class="dot" id="live"></span><span id="role">—</span> · <span id="node">—</span></span>
  <span class="meta">v<span id="ver">—</span></span>
  <span class="meta">uptime <span id="uptime">—</span></span>
  <span class="meta">sessions <span id="count">0</span></span>
  <span class="meta" id="rejects"></span>
</header>
<table>
  <thead><tr>
    <th>peer</th><th>via</th><th>up</th>
    <th>&#8595; rate</th><th>&#8593; rate</th><th>rtt</th><th>loss</th><th>key</th>
    <th>rx</th><th>tx</th><th>rx pkts</th><th>tx pkts</th><th>inval</th><th>replay</th>
  </tr></thead>
  <tbody id="rows"></tbody>
</table>
<div class="empty" id="empty" hidden>no active sessions</div>
<footer>auto-refresh 2s · <a href="metrics" style="color:#58a6ff">/metrics</a></footer>
<script>
var prev={};
function human(n){var u=['B','K','M','G','T'],i=0;n=n||0;while(n>=1024&&i<u.length-1){n/=1024;i++}return (i?n.toFixed(1):n)+u[i]}
function dur(s){s=Math.floor(s);var d=Math.floor(s/86400);s%=86400;var h=Math.floor(s/3600);s%=3600;var m=Math.floor(s/60);s%=60;
  if(d)return d+'d'+h+'h';if(h)return h+'h'+m+'m';if(m)return m+'m'+s+'s';return s+'s'}
function rate(name,key,bytes,nowMs){var k=name+'|'+key,p=prev[k];prev[k]={b:bytes,t:nowMs};
  if(!p||nowMs<=p.t)return null;return (bytes-p.b)*1000/(nowMs-p.t)}
function cell(v,cls){var td=document.createElement('td');td.className='num'+(cls?' '+cls:'');td.textContent=v;return td}
async function tick(){
  var live=document.getElementById('live').parentElement;
  try{
    var r=await fetch('status.json',{cache:'no-store'});var s=await r.json();
    live.classList.remove('stale');
    document.getElementById('role').textContent=s.role;
    document.getElementById('node').textContent=s.node_id;
    document.getElementById('ver').textContent=s.version;
    document.getElementById('uptime').textContent=dur(s.uptime_seconds);
    document.getElementById('count').textContent=s.sessions.length;
    var rj=document.getElementById('rejects');
    if(s.rejects&&s.rejects.length){rj.textContent='rejects: '+s.rejects.map(function(x){return x.reason+' '+x.count}).join(' · ');rj.className='meta warn'}
    else{rj.textContent='';rj.className='meta'}
    var tb=document.getElementById('rows');tb.textContent='';
    document.getElementById('empty').hidden=s.sessions.length>0;
    for(var i=0;i<s.sessions.length;i++){var p=s.sessions[i];
      var dn=rate(p.name,'rx',p.rx_bytes,s.now_ms),up=rate(p.name,'tx',p.tx_bytes,s.now_ms);
      var lossCls=p.lost>0?'warn':'';var rttCls=p.rtt_ms>200?'bad':(p.rtt_ms>80?'warn':'ok');
      var tr=document.createElement('tr');
      var name=document.createElement('td');name.textContent=p.name;tr.appendChild(name);
      tr.appendChild(cell(p.transport));
      tr.appendChild(cell(dur(p.age_seconds)));
      tr.appendChild(cell(dn==null?'—':human(dn)+'/s'));
      tr.appendChild(cell(up==null?'—':human(up)+'/s'));
      tr.appendChild(cell(p.rtt_ms?p.rtt_ms.toFixed(1)+'ms':'—',rttCls));
      tr.appendChild(cell(p.lost,lossCls));
      var keyTxt='g'+p.generation+(p.rekeying?' ↻':'')+' · '+dur(p.key_age_seconds);
      tr.appendChild(cell(keyTxt,p.rekeying?'warn':''));
      tr.appendChild(cell(human(p.rx_bytes)));
      tr.appendChild(cell(human(p.tx_bytes)));
      tr.appendChild(cell(p.rx_packets));
      tr.appendChild(cell(p.tx_packets));
      tr.appendChild(cell(p.invalid,p.invalid>0?'bad':''));
      tr.appendChild(cell(p.replayed,p.replayed>0?'warn':''));
      tb.appendChild(tr);
    }
  }catch(e){live.classList.add('stale')}
}
tick();setInterval(tick,2000);
</script>
</body></html>`
