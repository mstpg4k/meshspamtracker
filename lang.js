// Language switcher for the MeshSpamTracker site. English is in the page itself;
// other languages are loaded from lang/<code>.json and applied to elements marked data-t.
(function(){
var NAMES={en:'English',pt:'Português',es:'Español',fr:'Français',de:'Deutsch',it:'Italiano',pl:'Polski'};
var base=(document.currentScript&&document.currentScript.src||'').replace(/lang\.js.*$/,'');
var page=document.documentElement.getAttribute('data-page')||'i';
var EN=null;
function saved(){try{return localStorage.getItem('mst_lang')}catch(e){return null}}
function pick(){
  var q=/[?&]lang=([a-z]{2})/.exec(location.search);
  if(q&&NAMES[q[1]])return q[1];
  var s=saved();if(s&&NAMES[s])return s;
  var l=navigator.languages||[navigator.language||'en'];
  for(var i=0;i<l.length;i++){var c=String(l[i]).slice(0,2).toLowerCase();if(NAMES[c])return c}
  return 'en';
}
function snap(){
  if(EN)return;EN={};
  document.querySelectorAll('[data-t]').forEach(function(e){EN[e.getAttribute('data-t')]=e.innerHTML});
  EN['title_'+page]=document.title;
  var m=document.querySelector('meta[name=description]');if(m)EN.desc=m.getAttribute('content');
  var a=document.querySelector('img[data-alt]');if(a)EN.alt=a.getAttribute('alt');
}
// home page: the demo video in the reader's language (img/meshspamtracker-demo-<code>.mp4, English without code)
function demo(code){
  var v=document.getElementById('demo'),a=document.getElementById('demodl');if(!v)return;
  var f='meshspamtracker-demo'+(code==='en'?'':'-'+code)+'.mp4',u=base+'img/'+f+'?v=6';
  if(v.src!==u){v.poster=base+'img/demo-poster-'+code+'.jpg';v.src=u}
  if(a){a.href=u;a.setAttribute('download',f)}
}
// board pictures with the screens in the reader's language: img/<name>-<code>.png, English without code
function pics(code){document.querySelectorAll('img[src],a[href]').forEach(function(e){var n=e.tagName=='A'?'href':'src',m=/^(.*img\/(?:t114-(?:s\d|screens?|finder|stop-ok|flood)|l1-screens?|v3-screens?|pair-code|live-map|hand-radio))(?:-(?:pt|es|fr|de|it|pl))?(\.(?:png|jpg|webp).*)$/.exec(e.getAttribute(n));if(m){var u=m[1]+(code=='en'?'':'-'+code)+m[2];if(u!=m[0])e.setAttribute(n,u)}})}
function apply(d,code){
  document.querySelectorAll('[data-t]').forEach(function(e){var k=e.getAttribute('data-t');if(d[k]!=null)e.innerHTML=d[k]});
  if(d['title_'+page])document.title=d['title_'+page];
  var m=document.querySelector('meta[name=description]');if(m&&d.desc)m.setAttribute('content',d.desc);
  var a=document.querySelector('img[data-alt]');if(a&&d.alt)a.setAttribute('alt',d.alt);
  document.documentElement.lang=code;
  var s=document.getElementById('langsel');if(s)s.value=code;
  demo(code);pics(code);
}
function set(code,keep){
  snap();
  if(keep){try{localStorage.setItem('mst_lang',code)}catch(e){}}
  if(code==='en'){apply(EN,'en');return}
  fetch(base+'lang/'+code+'.json?v=57').then(function(r){if(!r.ok)throw 0;return r.json()}).then(function(d){apply(d,code)}).catch(function(){apply(EN,'en')});
}
function init(){
  var nav=document.querySelector('header.top nav');
  if(nav){
    var s=document.createElement('select');s.id='langsel';s.style.cssText='margin-left:18px;background:#171b22;color:#e7eaf0;border:1px solid #2a313c;border-radius:6px;padding:4px 6px;font-size:14px';s.setAttribute('aria-label','Language');
    Object.keys(NAMES).forEach(function(c){var o=document.createElement('option');o.value=c;o.textContent=NAMES[c];s.appendChild(o)});
    s.onchange=function(){set(s.value,true)};
    nav.appendChild(s);
  }
  var c=pick();
  if(c!=='en')set(c,false);else if(nav)document.getElementById('langsel').value='en';
}
if(document.readyState==='loading')document.addEventListener('DOMContentLoaded',init);else init();
})();
