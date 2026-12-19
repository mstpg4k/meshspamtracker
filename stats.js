// Counts firmware downloads and installs as GoatCounter events (no cookies, no personal data).
document.addEventListener('click',function(e){
  var t=e.target,n='';
  while(t&&t!==document){
    if(t.tagName==='A'&&/\.(uf2|bin)(\?|$)/i.test(t.getAttribute('href')||'')){n='download '+t.getAttribute('href').split('/').pop().split('?')[0];break}
    if(t.tagName==='ESP-WEB-INSTALL-BUTTON'){n='install Heltec '+(/v4/.test(t.getAttribute('manifest')||'')?'V4':'V3')+' (browser)';break}
    t=t.parentNode}
  if(n&&window.goatcounter&&window.goatcounter.count)window.goatcounter.count({path:n,title:n,event:true});
},true);
