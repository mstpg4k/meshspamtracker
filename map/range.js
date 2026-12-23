// Terrain range for the map page: how much the hills between two points weaken a signal.
// Heights: Terrain Tiles on AWS (open data, PNG with the height coded in the colours), about 30 m between points.
// Model: free space + the worst single edge on the way (ITU-R P.526 knife edge), earth bulge for 4/3 radius.
// Houses and trees are not in it, so the result is the strongest signal the hills allow, never a forecast.
const RNG=(function(){
 const STEP=60,N=250,AZ=540,KM=STEP*N/1000,RX=1.5,GROW=2,TILES=new Map(),RAD=Math.PI/180,KY=111320;
 const zoom=la=>Math.cos(la*RAD)>0.65?12:11;
 const px=(lo,z)=>(lo+180)/360*256*Math.pow(2,z);
 const py=(la,z)=>{const s=Math.sin(la*RAD);return(0.5-Math.log((1+s)/(1-s))/(4*Math.PI))*256*Math.pow(2,z)};
 function tile(z,x,y){const k=z+'/'+x+'/'+y;let t=TILES.get(k);if(t)return t;
  t=new Promise((ok,no)=>{const i=new Image();i.crossOrigin='anonymous';i.onerror=()=>{TILES.delete(k);no(new Error('terrain'))};
   i.onload=()=>{const c=document.createElement('canvas');c.width=c.height=256;const g=c.getContext('2d',{willReadFrequently:true});g.drawImage(i,0,0);const d=g.getImageData(0,0,256,256).data,h=new Float32Array(65536);
    for(let j=0;j<65536;j++){const v=d[4*j]*256+d[4*j+1]+d[4*j+2]/256-32768;h[j]=v<-15?-15:v}ok(h)};
   i.src='https://s3.amazonaws.com/elevation-tiles-prod/terrarium/'+k+'.png'});
  TILES.set(k,t);if(TILES.size>220)TILES.delete(TILES.keys().next().value);return t}
 // All heights within reach of one point; returns a function height(lat, lon) in metres.
 async function terrain(la,lo){const z=zoom(la),n=Math.pow(2,z),kx=KY*Math.cos(la*RAD),dy=(KM*1000+300)/KY,dx=(KM*1000+300)/kx,x0=Math.floor(px(lo-dx,z)/256),x1=Math.floor(px(lo+dx,z)/256),y0=Math.max(0,Math.floor(py(la+dy,z)/256)),y1=Math.min(n-1,Math.floor(py(la-dy,z)/256)),w=(x1-x0+1)*256,h=(y1-y0+1)*256,H=new Float32Array(w*h),J=[];
  for(let y=y0;y<=y1;y++)for(let x=x0;x<=x1;x++)J.push(tile(z,((x%n)+n)%n,y).then(t=>{for(let r=0;r<256;r++)H.set(t.subarray(r*256,r*256+256),((y-y0)*256+r)*w+(x-x0)*256)}));
  await Promise.all(J);
  return(a,b)=>{let x=px(b,z)-x0*256-.5,y=py(a,z)-y0*256-.5;x=Math.max(0,Math.min(w-1.001,x));y=Math.max(0,Math.min(h-1.001,y));const i=x|0,j=y|0,u=x-i,v=y-j,k=j*w+i;return(H[k]*(1-u)+H[k+1]*u)*(1-v)+(H[k+w]*(1-u)+H[k+w+1]*u)*v}}
 const edge=nu=>nu>-.78?6.9+20*Math.log10(Math.sqrt((nu-.1)*(nu-.1)+1)+nu-.1):0;
 const space=(m,mhz)=>32.45+20*Math.log10(mhz)+20*Math.log10(Math.max(m,60)/1000);
 function dist(a,b,c,d){return Math.hypot((c-a)*KY,(d-b)*KY*Math.cos(a*RAD))}
 // Loss in dB between a sender (h metres above ground) and a receiver in the hand.
 function loss(H,a,b,h,c,d,mhz){const m=dist(a,b,c,d),lam=299.79/mhz,n=Math.max(2,Math.round(m/STEP)),zs=H(a,b)+h,zr=H(c,d)+RX;let nu=-5;
  for(let i=1;i<n;i++){const t=i/n,d1=m*t,d2=m-d1;if(d1<STEP*.9||d2<STEP*.9)continue;nu=Math.max(nu,(H(a+(c-a)*t,b+(d-b)*t)+GROW-(zs+(zr-zs)*t-d1*d2/1.7e7))*Math.sqrt(2*m/(lam*d1*d2)))}
  return space(m,mhz)+edge(nu)}
 // Loss by the hills alone in every direction: Float32Array [direction * (N+1) + step].
 let ROOT=null,ROOTL=0;
 function around(H,la,lo,h,mhz){const lam=299.79/mhz,kx=KY*Math.cos(la*RAD),W=N+1,O=new Float32Array(AZ*W),z=new Float32Array(W);
  if(ROOTL!=lam){ROOT=new Float32Array(W*W);for(let n=2;n<W;n++)for(let i=1;i<n;i++)ROOT[n*W+i]=Math.sqrt(2*n/(lam*i*(n-i)*STEP));ROOTL=lam}
  const zs=H(la,lo)+h;
  for(let a=0;a<AZ;a++){const s=Math.sin(a/AZ*2*Math.PI),c=Math.cos(a/AZ*2*Math.PI);for(let i=1;i<W;i++)z[i]=H(la+c*i*STEP/KY,lo+s*i*STEP/kx)+GROW;
   for(let n=2;n<W;n++){const g=(z[n]-GROW+RX-zs)/n,q=n*W;let nu=-5;for(let i=1;i<n;i++){const v=(z[i]-zs-g*i+i*(n-i)*STEP*STEP/1.7e7)*ROOT[q+i];if(v>nu)nu=v}O[a*W+n]=edge(nu)}}
  return O}
 // Picture of around(): dark blue = open view, light blue = partly behind a hill. In world pixels of zoom 11.
 function picture(O,la,lo){const z=11,kx=KY*Math.cos(la*RAD),R=Math.ceil(px(lo+KM*1000/kx,z)-px(lo,z)),X=Math.round(px(lo,z)),Y=Math.round(py(la,z)),S=2*R+1,c=document.createElement('canvas');c.width=c.height=S;const g=c.getContext('2d'),I=g.createImageData(S,S),D=I.data,W=N+1;
  for(let j=0;j<S;j++){const v=(0.5-(Y-R+j+.5)/(256*Math.pow(2,z)))*2*Math.PI,a=Math.atan(Math.sinh(v))/RAD,dy=(a-la)*KY;for(let i=0;i<S;i++){const dx=((X-R+i+.5)/(256*Math.pow(2,z))*360-180-lo)*kx,n=Math.round(Math.hypot(dx,dy)/STEP);if(n>N)continue;
    const l=n<2?0:O[(Math.round((Math.atan2(dx,dy)/(2*Math.PI)+1)*AZ)%AZ)*W+n];if(l>=20)continue;const k=4*(j*S+i);if(l<9){D[k]=20;D[k+1]=95;D[k+2]=255;D[k+3]=125}else{D[k]=95;D[k+1]=190;D[k+2]=255;D[k+3]=85}}}
  g.putImageData(I,0,0);return{c,z,x:X-R,y:Y-R}}
 return{KM,terrain,loss,around,picture,dist}})();
