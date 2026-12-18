/* Exploded views for securityhub: each post is the device it attacks, taken apart.
   The bug is a seam in the accent colour, the exploit a thread running into it. */
(()=>{
/* ---------- isometric engine ---------- */
const C=Math.cos(Math.PI/6), R=Math.PI/180;
const P=p=>[(p[0]-p[1])*C,(p[0]+p[1])/2-p[2]];
const Pl=P; // linear part is the same map
const add=(a,b)=>[a[0]+b[0],a[1]+b[1],a[2]+b[2]];
const sc=(a,s)=>[a[0]*s,a[1]*s,a[2]*s];
const dot=(a,b)=>a[0]*b[0]+a[1]*b[1]+a[2]*b[2];
const f=n=>Math.round(n*100)/100;
const xy=p=>{const q=P(p);return f(q[0])+' '+f(q[1])};
const path=(ps,z=1)=>'M'+ps.map(xy).join('L')+(z?'Z':'');
const at=(F,a,b,c=0)=>add(add(add(F.o,sc(F.u,a)),sc(F.v,b)),sc(F.w,c));
const FLAT=(x,y,z)=>({o:[x,y,z],u:[1,0,0],v:[0,1,0],w:[0,0,1]});
const FRONT=(x,y,z)=>({o:[x,y,z],u:[1,0,0],v:[0,0,-1],w:[0,1,0]});
const SCR=(x,y,z)=>({o:[x,y,z],u:[1/(2*C),-1/(2*C),0],v:[0,0,-1],w:[.5,.75,0]}); // ponytail: screen-aligned plane, oblique depth
const TILT=(x,y,z,d)=>{const c=Math.cos(d*R),s=Math.sin(d*R);return{o:[x,y,z],u:[1,0,0],v:[0,c,-s],w:[0,s,c]}};
const Lt=(()=>{const l=[1,-.3,-.4],m=Math.hypot(...l);return l.map(x=>x/m)})();
const shade=n=>{const d=dot(n,Lt);return d>.72?4:d>.42?3:d>.12?2:d>-.2?1:0};
const rng=s=>()=>{s|=0;s=s+0x6D2B79F5|0;let t=Math.imul(s^s>>>15,1|s);t=t+Math.imul(t^t>>>7,61|t)^t;return((t^t>>>14)>>>0)/4294967296};

/* 2D shapes */
const rect=(w,h,x=0,y=0)=>[[x,y],[x+w,y],[x+w,y+h],[x,y+h]];
const circ=(r,n=48,cx=0,cy=0)=>Array.from({length:n},(_,i)=>{const a=i/n*2*Math.PI;return[cx+r*Math.cos(a),cy+r*Math.sin(a)]});
const rrect=(w,h,r,x=0,y=0,n=5)=>{const p=[];[[x+w-r,y+r,-90],[x+w-r,y+h-r,0],[x+r,y+h-r,90],[x+r,y+r,180]].forEach(([cx,cy,a0])=>{for(let i=0;i<=n;i++){const a=(a0+90*i/n)*R;p.push([cx+r*Math.cos(a),cy+r*Math.sin(a)])}});return p};
const gear=(ro,rr,N,ph=0)=>{const p=[],t=2*Math.PI/N;for(let i=0;i<N;i++){const a=i*t+ph;[[rr,0],[rr,.45],[ro,.6],[ro,.85]].forEach(([r,k])=>p.push([r*Math.cos(a+k*t),r*Math.sin(a+k*t)]))}return p};
const star=(r1,r2)=>{const p=[],n=64;for(let i=0;i<n;i++){const t=i/n*2*Math.PI,c=Math.cos(t),s=Math.sin(t);p.push([r1*Math.sign(c)*Math.pow(Math.abs(c),2.6),r1*Math.sign(s)*Math.pow(Math.abs(s),2.6)])}return p};
const bubble=(w,h,r)=>{const p=rrect(w,h,r);p.splice(12,0,[40,h],[16,h+26],[28,h]);return p};
/* 2D svg snippets for face drawings (local units) */
const C2=(cx,cy,r,cls='dl',ex='')=>`<circle class="${cls}" cx="${cx}" cy="${cy}" r="${r}" ${ex}/>`;
const Ln=(x1,y1,x2,y2,cls='dl')=>`<path class="${cls}" d="M${x1} ${y1}L${x2} ${y2}"/>`;
const Tx=(x,y,s,t,cls='ft',ex='')=>`<text class="${cls}" x="${x}" y="${y}" font-size="${s}" ${ex}>${t}</text>`;

/* crack: a straight-running fracture. It zigzags in short, sharp, straight segments around one
   heading (no drift, so it never wanders like a root), tapers to a point, and throws at most one
   short straight spur at a hard angle. Local coords. */
function crack(seed,x,y,ang,len,w,segs=7,br=1){
  const r=rng(seed);let d='';
  const one=(x,y,a0,len,w,segs)=>{const p=[[x,y]];let side=r()<.5?1:-1;
    for(let i=0;i<segs;i++){side=-side;const a=a0+side*(.28+r()*.32),l=len/segs*(.8+r()*.4),q=p[p.length-1];p.push([q[0]+Math.cos(a)*l,q[1]+Math.sin(a)*l])}
    const L=[],Rr=[];p.forEach((q,i)=>{const nx=p[Math.min(i+1,segs)],pv=p[Math.max(i-1,0)];const dx=nx[0]-pv[0],dy=nx[1]-pv[1],m=Math.hypot(dx,dy)||1;const ww=w*Math.pow(1-i/segs,.8)/2;L.push([q[0]-dy/m*ww,q[1]+dx/m*ww]);Rr.push([q[0]+dy/m*ww,q[1]-dx/m*ww])});
    d+='M'+L.concat(Rr.reverse()).map(q=>f(q[0])+' '+f(q[1])).join('L')+'Z';return p};
  const main=one(x,y,ang,len,w*.55,segs);
  if(br>0&&segs>3){const q=main[Math.floor(segs*.45)];one(q[0],q[1],ang+(r()<.5?1:-1)*1.05,len*.22,w*.3,3)}
  return d;
}


/* Calibre build: flat tonal faces (no dots, no texture), line work, text callouts. The poisoned data is a
   bright line drawn in painter's order between the parts (flow/via/arrow), so parts hide it where it passes
   through them. (The CTF scene still uses a seam for the bug and a thread drawn on top.) */
function build(svg){
  const out=[],top=[];
  const S={
    open(a){out.push(`<g ${a}>`)}, close(){out.push('</g>')},
    // the poisoned data, segment i of the flow: drawn now, so whatever is drawn later covers it
    flow(a,b,i){svg.classList.add('threaded');const A=P(a),B=P(b);out.push(`<path class="fl" style="--i:${i}" d="M${f(A[0])} ${f(A[1])}L${f(B[0])} ${f(B[1])}"/>`)},
    via(p,i){const T=P(p);out.push(`<circle class="fv" style="--i:${i}" cx="${f(T[0])}" cy="${f(T[1])}"/>`)}, // where it enters a part
    arrow(a,b,i){const A=P(a),B=P(b),m=Math.hypot(B[0]-A[0],B[1]-A[1]),ux=(B[0]-A[0])/m,uy=(B[1]-A[1])/m;
      out.push(`<path class="fa" style="--i:${i}" d="M${f(B[0])} ${f(B[1])}L${f(B[0]-ux*12-uy*5)} ${f(B[1]-uy*12+ux*5)}L${f(B[0]-ux*12+uy*5)} ${f(B[1]-uy*12-ux*5)}Z"/>`)},
    prism(F,poly,w0,w1,opt={}){
      const n=poly.length;let ar=0;
      for(let i=0;i<n;i++){const a=poly[i],b=poly[(i+1)%n];ar+=a[0]*b[1]-b[0]*a[1]}
      const sg=ar>0?1:-1;
      const A=poly.map(([a,b])=>at(F,a,b,w0)),B=poly.map(([a,b])=>at(F,a,b,w1));
      const tv=dot(F.w,[1,1,1])>0, near=tv?B:A, far=tv?A:B;
      const q=[];
      for(let i=0;i<n;i++){const j=(i+1)%n,ea=poly[j][0]-poly[i][0],eb=poly[j][1]-poly[i][1];
        let nr=add(sc(F.u,eb*sg),sc(F.v,-ea*sg));const m=Math.hypot(...nr)||1;nr=sc(nr,1/m);
        q.push({i,j,n:nr,vis:dot(nr,[1,1,1])>1e-6,d:dot(add(near[i],near[j]),[1,1,1])})}
      const turn=i=>{const p0=poly[(i-1+n)%n],p1=poly[i],p2=poly[(i+1)%n];let d=Math.abs(Math.atan2(p2[1]-p1[1],p2[0]-p1[0])-Math.atan2(p1[1]-p0[1],p1[0]-p0[0]));if(d>Math.PI)d=2*Math.PI-d;return d};
      const m=opt.m?' m'+opt.m:'';
      let g='';
      q.filter(x=>x.vis).sort((a,b)=>a.d-b.d).forEach(x=>{g+=`<path class="s${shade(x.n)}${m}" d="${path([far[x.i],far[x.j],near[x.j],near[x.i]])}"/>`});
      const cd=path(near);
      g+=`<path class="c${m}" d="${cd}"/>`;
      let s='';
      q.forEach(x=>{if(x.vis)s+=`M${xy(far[x.i])}L${xy(far[x.j])}`});
      for(let i=0;i<n;i++){const q0=q[(i-1+n)%n],q1=q[i];if(q0.vis!==q1.vis||(q0.vis&&turn(i)>.35))s+=`M${xy(far[i])}L${xy(near[i])}`}
      g+=`<path class="ol" d="${s}${cd}"/>`;
      out.push(`<g>${g}</g>`);
    },
    face(F,w,inner){const u=Pl(F.u),v=Pl(F.v),e=P(at(F,0,0,w));
      out.push(`<g transform="matrix(${f(u[0])} ${f(u[1])} ${f(v[0])} ${f(v[1])} ${f(e[0])} ${f(e[1])})">${inner}</g>`)},
    axis(a,b){out.push(`<path class="ax" d="M${xy(a)}L${xy(b)}"/>`)},
    dash(a,b){out.push(`<path class="dh" d="M${xy(a)}L${xy(b)}"/>`)},
    // a text callout: dot on the part, a hairline, then the label
    note(p,dx,dy,label,sub){const T=P(p),L=[T[0]+dx,T[1]+dy],r=dx>=0,tx=L[0]+(r?6:-6),an=r?'start':'end';
      top.push(`<circle class="nd" cx="${f(T[0])}" cy="${f(T[1])}" r="2.4"/><path class="ld" d="M${f(T[0])} ${f(T[1])}L${f(L[0])} ${f(L[1])}"/>`+
        `<text class="lb" x="${f(tx)}" y="${f(L[1]+4)}" text-anchor="${an}">${label}</text>`+(sub?`<text class="ls" x="${f(tx)}" y="${f(L[1]+4)}" dy="1.5em" text-anchor="${an}">${sub}</text>`:''))},
    xline(ps,dotted){const q=ps.map(P),d='M'+q.map(p=>f(p[0])+' '+f(p[1])).join('L');
      if(dotted){top.push(`<path class="xd" d="${d}"/>`);return}
      const B=q[q.length-1],A=q[q.length-2],mm=Math.hypot(B[0]-A[0],B[1]-A[1]),ux=(B[0]-A[0])/mm,uy=(B[1]-A[1])/mm;
      const h=`M${f(B[0])} ${f(B[1])}L${f(B[0]-ux*11-uy*4)} ${f(B[1]-uy*11+ux*4)}L${f(B[0]-ux*11+uy*4)} ${f(B[1]-uy*11-ux*4)}Z`;
      top.push(`<path class="xl" pathLength="1" d="${d}"/><path class="xa" d="${h}"/>`+q.slice(0,-1).map(p=>`<circle class="xa" cx="${f(p[0])}" cy="${f(p[1])}" r="3"/>`).join(''))}
  };
  S.done=()=>{svg.innerHTML=`<g class="root">${out.join('')}${top.join('')}</g>`};
  return S;
}
/* helpers shared by scenes */
const screw=(S,x,y,z,r=4)=>{S.prism(FLAT(x,y,z),circ(r,16),0,2.5,{m:'g'});S.face(FLAT(x,y,z+2.5),0,`<path class="dl" d="M${-r*.6} 0H${r*.6}"/>`)};
const bars=(rows,x,y,h,gap)=>rows.map((w,i)=>`<rect class="bar" x="${x}" y="${y+i*gap}" width="${w}" height="${h}" rx="${h/2}"/>`).join('');
const seam=(seed,x,y,a,l,w)=>`<path class="crk" d="${crack(seed,x,y,a,l,w,8,3)}"/>`;

const SIDE=(x,y,z)=>({o:[x,y,z],u:[0,1,0],v:[0,0,-1],w:[1,0,0]});
const XF=(x,y,z)=>({o:[x,y,z],u:[0,-1,0],v:[0,0,-1],w:[1,0,0]}); // a disc on an x-axis, face readable from the front

const SCENES={
phase(S){
  // PhaseShift, one browser-window layer per stage, top to bottom in chain order. The page (realm A)
  // swaps the Set iterator and hands its Set to an iframe (realm B); DFG proves the spread in A but
  // watches B (bug 1), giving read/write; WebCore's wrapper map leaves a fresh image's __LINKEDIT
  // writable; dyld's function-variant fixups sign whatever they are pointed at (bug 2).
  // The poisoned data is one white line, drawn between the layers so each plate hides it where it passes through.
  const W=360,H=230,gap=100,Z=i=>(4-i)*gap,L=i=>FLAT(0,0,Z(i));
  const nl=(p,Y,l,s)=>{const T=P(p);S.note(p,-236-T[0],Y-T[1],l,s)}; // left column
  const nr=(p,Y,l,s)=>{const T=P(p);S.note(p,330-T[0],Y-T[1],l,s)}; // right column
  const big=(n,ex='')=>`style="font-size:${n}px" ${ex}`; // ponytail: inline size beats the .ft default, so text stays legible when the drawing scales down
  const corners=[[16,16],[W-16,16],[W-16,H-16],[16,H-16]];
  const Z2=Z(2)+6,Z3=Z(3)+6;
  // parts sit forward on their plates and the line enters them at their front edges: a drop between plates
  // only shows where it comes out in front of the plate above
  const Fx=FLAT(W-180,H-96,Z(4)+6),Wm=FLAT(24,H-90,Z3),Dfg=FLAT(26+2*82,H-80,Z2+24),Ifr=FLAT(W-196,H-120,Z(1)+5);
  const Sx=W+86,Sy=H*.3,Sz=Z(1)+gap*.45,ss=36,Cube=FLAT(Sx,Sy,Sz);
  // where the poisoned data touches each part, in order
  const a0=at(L(0),300,190,8),set=at(Cube,ss/2,ss/2,ss),ifr=at(Ifr,86,108,7),dfg=at(Dfg,56,58,0),wm=at(Wm,128,72,12),q=at(Fx,110,70,16); // right of the part names, so the line never crosses text
  corners.forEach(([a,b])=>S.dash(at(L(4),a,b,6),at(L(0),a,b,0)));
  // dyld: the freshly loaded libdispatch, and the variant-fixup pass lacquered dark (Quadrature).
  // Everything sits in the front strip: the plates above hide the back half of each plate.
  S.open('class="ex" style="--d:-1"');
  S.prism(L(4),rrect(W,H,14),0,6,{});
  const Im=FLAT(22,130,Z(4)+6);
  S.prism(Im,rect(150,82),0,8,{});
  S.face(Im,8,Tx(12,26,14,'libdispatch','ft',big(14))+`<rect class="well" x="10" y="44" width="130" height="26" rx="3"/>`+Tx(18,62,13,'__LINKEDIT','ft',big(13)));
  S.prism(Fx,rect(140,74),0,16,{m:'d'});
  corners.forEach(([a,b])=>screw(S,a,b,Z(4)+6));
  S.close();
  S.flow(wm,q,4);S.arrow(wm,q,4);
  // WebCore: two worker ImageBitmaps, and the DOM wrapper map that protects the wrong page
  S.open('class="ex" style="--d:-.5"');
  S.prism(L(3),rrect(W,H,14),0,6,{});
  [196,272].forEach(x=>{const B=FLAT(x,140,Z3);S.prism(B,rect(62,62),0,8,{});S.face(B,8,bars([40,28],12,14,7,14))});
  S.prism(Wm,rrect(150,76,6),0,12,{m:'g'});
  S.face(Wm,12,Tx(14,30,14,'wrapper map','ft',big(14))+bars([110,80],14,46,8,14));
  corners.forEach(([a,b])=>screw(S,a,b,Z3));
  S.close();
  S.via(wm,3);S.flow(dfg,wm,3);
  // JavaScriptCore: four tiers, raised and named; DFG lacquered dark
  S.open('class="ex" style="--d:0"');
  S.prism(L(2),rrect(W,H,14),0,6,{});
  ['LLInt','Baseline','DFG','FTL'].forEach((t,i)=>{const F=FLAT(26+i*82,H-80,Z2),h=10+i*7;
    S.prism(F,rrect(66,62,6),0,h,{m:i===2?'d':''});
    S.face(FLAT(26+i*82,H-80,Z2+h),0,Tx(33,56,12,t,'ft',big(12,'text-anchor="middle"'))); // front edge: the plate above hides the back
  });
  corners.forEach(([a,b])=>screw(S,a,b,Z2));
  S.close();
  S.via(dfg,2);S.flow(ifr,dfg,2);
  // iframe, realm B
  S.open('class="ex" style="--d:.5"');
  S.prism(L(1),rrect(W,H,14),0,5,{});
  S.prism(Ifr,rrect(170,112,8),0,7,{});
  S.face(Ifr,7,`<path class="dl" d="M0 22H170"/>`+Tx(12,16,12,'iframe','ft',big(12))+bars([110,80,96],18,40,8,18));
  S.close();
  S.via(ifr,1);S.flow(set,ifr,1);S.flow(a0,set,0);
  // the Set that crosses realms
  S.prism(Cube,rect(ss,ss),0,ss,{m:'g'});
  S.via(set,0);
  // the window, realm A, printing what Foundation read
  S.open('class="ex" style="--d:1"');
  S.prism(L(0),rrect(W,H,14),0,8,{});
  S.face(L(0),8,`<path class="dl" d="M0 34H${W}"/>`+[18,36,54].map(x=>`<circle class="tl" cx="${x}" cy="17" r="5.5"/>`).join('')+
    `<rect class="well" x="78" y="8" width="${W-100}" height="18" rx="9"/>`+
    ['root:*:0:0','daemon:*:1:1'].map((t,i)=>Tx(22,60+i*22,15,t,'ft',big(15))).join('')+
    `<rect class="slot" x="${W-196}" y="${H-120}" width="170" height="112" rx="8"/>`);
  S.close();
  S.via(a0,0);
  nr(at(L(0),W,H*.25,8),-209,'Safari TP','realm A · prints /etc/passwd');
  S.note(at(Cube,ss,ss*.5,ss*.5),56,-30,'Set','iterator swapped');
  nr(at(L(2),W,H*.25,6),-7,'JavaScriptCore','addrof · fakeobj → R/W');
  nr(at(L(3),W,H*.25,6),93,'WebCore','ImageBitmap loads a dylib');
  nr(at(L(4),W,H*.25,6),193,'dyld','function-variant fixups');
  nl(at(L(1),0,H*.5,5),-262,'iframe','realm B returns the Set');
  nl(at(Dfg,0,62,0),-80,'DFG tier','proves in A, watches B');
  nl(at(Wm,0,60,12),22,'Wrapper map','__LINKEDIT left writable');
  nl(at(Fx,20,60,16),150,'Quadrature','signs what it is handed');
},

dirty(S){
  // DirtySlide as a tapered stack of the parts it goes through, top to bottom in chain order: the child
  // process; the thin v5 slide page whose last slot is the first hop; XNU, the slide walker dark; the leaf
  // page table next door, one PTE forged; the physical-memory board, the credential's chip lit.
  // The poisoned data is one white line, drawn between the layers so each part hides it where it passes through.
  const nt=(p,X,Y,l,s)=>{const T=P(p);S.note(p,X-T[0],Y-T[1],l,s)}; // leader ends at screen (X,Y)
  const big=(n,ex='')=>`style="font-size:${n}px" ${ex}`;
  const Bw=380,Bh=200,Bd=FLAT(-Bw/2,-Bh/2,0),chip=i=>FLAT(-Bw/2+24+i*56,10,10),CRED=5;
  // the line enters each part near its front edge: a drop between parts only shows where it comes out in front
  const Tl=FLAT(-150,-95,100),Pte=FLAT(-150+12+5*48,-95+10+6*25,108),Wk=FLAT(18,28,220),Pg=FLAT(-95,-65,300),Hop=FLAT(-95+160,-65+105,303),Tm=FLAT(-80,-55,380);
  // where the poisoned data touches each part, in order
  const t0=at(Tm,140,100,8),hop=at(Hop,11,7,4),wk=at(Wk,58,48,10),pte=at(Pte,21,9,6),cr=at(chip(CRED),12,56,8);
  [[-80,-55],[80,-55],[80,55],[-80,55]].forEach(([a,b])=>S.dash([a,b,10],[a,b,380]));
  // physical memory: a long board, chips along the front, contacts on the front edge
  S.open('class="ex" style="--d:-1"');
  S.prism(Bd,rect(Bw,Bh),0,10,{});
  let pins='';for(let i=0;i<29;i++)pins+=`<rect class="well" x="${f(24+i*11.4)}" y="${Bh-13}" width="6" height="9"/>`;
  S.face(Bd,10,pins);
  for(let i=0;i<6;i++){S.prism(chip(i),rect(42,60),0,8,{m:i===CRED?'g':'d'})}
  S.face(FLAT(-Bw/2+24+CRED*56,10,18),0,Tx(27,32,12,'uid 0','ft',big(12,'text-anchor="middle"')));
  S.close();
  S.flow(pte,cr,3);S.arrow(pte,cr,3);
  // leaf page table: a tile of PTEs, one forged
  S.open('class="ex" style="--d:-.5"');
  S.prism(Tl,rect(300,190),0,8,{});
  let pt='';for(let r=0;r<7;r++)for(let c=0;c<6;c++)if(!(r===6&&c===5))pt+=`<rect class="win" x="${12+c*48}" y="${10+r*25}" width="42" height="18" rx="2"/>`;
  S.face(Tl,8,pt);
  S.prism(Pte,rect(42,18),0,6,{m:'g'});
  S.close();
  S.via(pte,2);S.flow(wk,pte,2);
  // XNU: a thick package; on its die, the slide walker, dark
  S.open('class="ex" style="--d:0"');
  S.prism(FLAT(-110,-110,190),rrect(220,220,10),0,26,{m:'d'});
  const Die=FLAT(-85,-85,216);
  S.prism(Die,rect(170,170),0,4,{});
  S.face(Die,4,bars([70,50],14,14,8,16));
  S.prism(Wk,rect(62,52),0,10,{m:'d'});
  S.close();
  S.via(wk,1);S.flow(hop,wk,1);
  // the slide page: a thin sheet of 8-byte slots; the last slot is the first hop
  S.open('class="ex" style="--d:.5"');
  S.prism(Pg,rect(190,130),0,3,{m:'g'});
  let sl='';for(let r=0;r<6;r++)for(let c=0;c<7;c++)if(r<5||c<6)sl+=`<rect class="win" x="${10+c*25}" y="${10+r*19}" width="22" height="14" rx="2"/>`;
  S.face(Pg,3,sl);
  S.prism(Hop,rect(22,14),0,4,{m:'d'});
  S.close();
  S.via(hop,0);S.flow(t0,hop,0);
  // the child process, now root
  S.open('class="ex" style="--d:1"');
  S.prism(Tm,rrect(160,110,8),0,8,{});
  S.face(Tm,8,`<path class="dl" d="M0 20H160"/>`+[12,24,36].map(x=>`<circle class="tl" cx="${x}" cy="10" r="3.5"/>`).join('')+
    `<rect class="scr" x="8" y="26" width="144" height="76" rx="4"/>`+
    ['$ ./dirtyslide','getuid=0x0','uid=0(root)'].map((t,i)=>`<text class="tt" x="16" y="${48+i*20}" ${big(14)}>${t}</text>`).join(''));
  S.close();
  S.via(t0,0);
  nt(at(Tm,160,0,8),150,-395,'Child process','unentitled, now root');
  nt(at(Pg,190,0,3),172,-300,'v5 slide page','last slot = first hop');
  nt(at(FLAT(-110,-110,216),220,0,0),222,-232,'XNU','vm_shared_region');
  nt(at(Tl,300,0,8),244,-96,'Leaf page table','the frame next door');
  nt(at(Bd,Bw,0,10),300,48,'Physical memory','VM only (SPTM)');
  nt(at(Wk,0,52,10),-215,-200,'slide_page_v5()','no page bound');
  nt(at(Pte,42,9,6),262,-22,'Forged PTE','maps any frame');
  nt(at(chip(CRED),42,60,8),176,142,'posix_cred','uid 501 → 0');
},

wrap(S){
  // Dirty Wrap, top to bottom in chain order: the unprivileged shell; the kTLS record, an sk_msg ring of
  // scatterlist slots, dark because the bug lives there; the page cache, /etc/passwd's page lit; the disk,
  // which the bug never touches. The white line is the copy: it lands in an unused slot past sg.end,
  // wraps most of the way round the ring to sg.start (the spliced file page) and goes down into that page.
  const nt=(p,X,Y,l,s)=>{const T=P(p);S.note(p,X-T[0],Y-T[1],l,s)}; // leader ends at screen (X,Y)
  const big=(n,ex='')=>`style="font-size:${n}px" ${ex}`;
  const pol=(r,a)=>[r*Math.cos(a*R),r*Math.sin(a*R)];
  const sector=(r1,r2,a0,a1)=>{const [x0,y0]=pol(r2,a0),[x1,y1]=pol(r2,a1),[x2,y2]=pol(r1,a1),[x3,y3]=pol(r1,a0);
    return `M${f(x0)} ${f(y0)}A${r2} ${r2} 0 0 1 ${f(x1)} ${f(y1)}L${f(x2)} ${f(y2)}A${r1} ${r1} 0 0 0 ${f(x3)} ${f(y3)}Z`};
  const RZ=230,Ring=FLAT(0,0,RZ-10),Top=FLAT(0,0,RZ),R1=68,R2=108,RM=(R1+R2)/2;
  const START=75,END=105,CUR=135; // slot centres in degrees: the record holds one grown element, the cursor sits past it
  const Su=FLAT(-24,36,118),Tm=FLAT(-85,-55,330);
  // where the copy touches each part, in order
  const t0=at(Tm,150,96,8),cur=[...pol(RM,CUR),RZ],st=[...pol(RM,START),RZ],su=at(Su,24,26,6);
  // the disk: a drive with its platter; the bug never reaches it
  S.open('class="ex" style="--d:-1"');
  S.prism(FLAT(-130,-100,0),rrect(260,200,12),0,14,{});
  S.prism(FLAT(0,0,14),circ(84,48),0,3,{});
  S.face(FLAT(0,0,17),0,C2(0,0,60)+C2(0,0,36));
  S.prism(FLAT(0,0,17),circ(11,24),0,4,{m:'g'});
  S.close();
  // the page cache: pages of read-only files; /etc/passwd's page lit, its root line rewritten
  S.open('class="ex" style="--d:-.33"');
  const Pc=FLAT(-150,-100,110);
  S.prism(Pc,rect(300,200),0,8,{});
  let pg='';for(let r=0;r<3;r++)for(let c=0;c<5;c++)if(!(r===2&&c===2))pg+=`<rect class="win" x="${14+c*56}" y="${16+r*60}" width="48" height="52" rx="3"/>`;
  S.face(Pc,8,pg);
  S.prism(Su,rect(48,52),0,6,{m:'g'});
  S.face(Su,6,Tx(24,40,12,'passwd','ft',big(12,'text-anchor="middle"')));
  S.close();
  S.flow(st,su,2);S.arrow(st,su,2);
  // the kTLS record: an sk_msg ring of slots; the two used slots, the cursor's unused slot dashed
  S.open('class="ex" style="--d:.33"');
  S.prism(Ring,circ(120,64),0,10,{m:'d'});
  let ring='';for(let i=0;i<12;i++){const a=i*30;const c=a+15;
    const d=sector(R1,R2,a,a+30);ring+=(c===START||c===END)?`<path class="c mg" d="${d}"/><path class="win" d="${d}"/>`:`<path class="${c===CUR?'slot':'win'}" d="${d}"/>`} // used slots lit, the cursor's dashed
  S.face(Top,0,ring+Tx(0,-4,13,'sk_msg','ft',big(13,'text-anchor="middle"'))+Tx(0,14,11,'tls_sw','ft',big(11,'text-anchor="middle"'))+
    `<path class="fl" style="--i:1" d="M${f(pol(RM,CUR)[0])} ${f(pol(RM,CUR)[1])}A${RM} ${RM} 0 1 1 ${f(pol(RM,START+360)[0])} ${f(pol(RM,START+360)[1])}"/>`);
  S.close();
  S.via(st,1);S.flow(t0,cur,0);S.via(cur,0);
  // the unprivileged shell, now root
  S.open('class="ex" style="--d:1"');
  S.prism(Tm,rrect(170,110,8),0,8,{});
  S.face(Tm,8,`<path class="dl" d="M0 20H170"/>`+[12,24,36].map(x=>`<circle class="tl" cx="${x}" cy="10" r="3.5"/>`).join('')+
    `<rect class="scr" x="8" y="26" width="154" height="76" rx="4"/>`+
    ['$ ./poc','$ su root','uid=0(root)'].map((t,i)=>`<text class="tt" x="16" y="${48+i*20}" ${big(14)}>${t}</text>`).join(''));
  S.close();
  S.via(t0,0);
  nt(at(Tm,170,0,8),160,-345,'Unprivileged shell','splice() + send()');
  nt([...pol(120,-45),RZ],192,-244,'kTLS record','sk_msg ring of slots');
  nt(at(Pc,300,0,8),252,-104,'Page cache','read-only files');
  nt(at(FLAT(-130,-100,0),260,0,14),236,8,'Disk','never written');
  nt(cur,-178,-262,'Copy cursor','stale: past sg.end');
  nt(st,-196,-198,'sg.start','the spliced file page');
  nt(at(Su,0,40,6),-232,-78,'/etc/passwd page','root line rewritten');
},

mach(S){
  // machsec: a Mach-O taken apart layer by layer and read through a loupe. The callouts are the
  // report: which mitigation each part reveals. Analysis, so no seam and no thread.
  const W=230,D=150,gap=62,L=z=>FLAT(0,0,z);
  [[0,0],[W,0],[W,D],[0,D]].forEach(([a,b])=>S.dash([a,b,30],[a,b,5*gap+30]));
  // segments
  S.open('class="ex" style="--d:-1"');
  [[0,96,''],[96,76,'d'],[172,58,'']].forEach(([x,w,m])=>S.prism(FLAT(x,0,0),rect(w-4,D),0,30,{m}));
  S.close();
  // load commands, one slab each
  const cmds=['LC_SEGMENT_64 __AUTH','LC_DYLD_CHAINED_FIXUPS','LC_CODE_SIGNATURE','LC_ENCRYPTION_INFO_64'];
  cmds.forEach((t,i)=>{S.open(`class="ex" style="--d:${(i*.3).toFixed(1)}"`);S.prism(L((i+1)*gap+30),rect(W,D),0,6,{m:i===0?'g':''});S.close()});
  // header
  S.open('class="ex" style="--d:1.4"');
  S.prism(L(5*gap+30),rect(W,D),0,10,{});
  S.face(L(5*gap+30),10,`<text class="ft" x="14" y="24" font-size="13">mach_header_64</text><text class="ft" x="14" y="44" font-size="10">MH_PIE · MH_NO_HEAP_EXEC</text>`);
  S.close();
  // loupe
  const Lf=TILT(-70,D+40,5*gap+40,52),r=40;
  S.open('class="ex" style="--d:1.8"');
  const hp=[[0,-5],[70,-7],[74,-3],[74,3],[70,7],[0,5]].map(([a,b])=>{const c=Math.cos(40*R),s=Math.sin(40*R);a+=r-2;return[a*c-b*s,a*s+b*c]});
  S.prism(Lf,hp,-5,4,{m:'d'});
  S.prism(Lf,circ(r,48),-4,5,{m:'g'});
  S.prism(Lf,circ(r-7,48),5,6,{m:'w'});
  S.close();
  S.note(at(L(5*gap+30),W,D*.3,5),70,-14,'mach_header_64','MH_PIE → PIE');
  S.note(at(L(4*gap+30),W,D*.3,3),70,-6,'LC_ENCRYPTION_INFO','encrypted or not');
  S.note(at(L(3*gap+30),W,D*.3,3),70,0,'LC_CODE_SIGNATURE','signed · hardened runtime');
  S.note(at(L(2*gap+30),W,D*.3,3),70,6,'Chained fixups','modern dyld');
  S.note(at(L(gap+30),W,D*.3,3),70,12,'__AUTH segment','arm64e → PAC');
  S.note(at(FLAT(96,0,0),36,D,15),-60,60,'__DATA','__stack_chk_guard → canary');
  S.note(at(Lf,-r,0,6),-50,-30,'machsec','reads it all');
},
ctf(S){
  // a wargame as a padlock: the key is the exploit, one pin is the bug, the shackle is the flag.
  const Bx=0,By=0,Bz=150,bw=130,bh=104,bd=50;
  const Bo=FRONT(Bx,By,Bz);
  S.prism(Bo,rrect(bw,bh,16),0,bd,{m:'d'});
  S.face(Bo,bd,`<circle class="kh" cx="${bw/2}" cy="44" r="10"/><path class="kh" d="M${bw/2-5} 50h10l4 26h-18z"/>`);
  // shackle lifts away: the flag
  const cx=bw/2,u=[];for(let k=0;k<=14;k++){const t=Math.PI+k/14*Math.PI;u.push([cx+40*Math.cos(t),-26+40*Math.sin(t)])}
  const sh=[[cx-40,6],...u,[cx+40,6],[cx+28,6],...u.slice().reverse().map(([a,b])=>[cx+(a-cx)*28/40,-26+(b+26)*28/40]),[cx-28,6]];
  S.open('class="ex" style="--d:1.6"');
  S.prism(FRONT(Bx,By+2,Bz+6),sh,0,14,{m:'g'});
  S.close();
  // pins, pulled up out of the body; pin 3 broken
  S.open('class="ex" style="--d:.8"');
  for(let i=0;i<5;i++){const x=Bx+22+i*22,F=FLAT(x,By+bd*.5,Bz+20+i%2*8);S.prism(F,circ(6,18),0,18+(i*7)%13,{m:'g'});
    if(i===2)S.face(FLAT(x,By+bd*.5,Bz+20+18+(i*7)%13),0,seam(77,-6,0,0,14,4))}
  S.close();
  // the key
  const K=FRONT(-170,bd*.5,96);
  S.open('class="ex" style="--d:-.6"');
  S.prism(K,[[0,0],[40,0],[40,10],[120,10],[120,14],[112,14],[112,22],[104,22],[104,14],[92,14],[92,24],[84,24],[84,14],[40,14],[40,24],[0,24]],0,6,{m:'g'});
  S.prism(FRONT(-186,bd*.5,84),circ(22,32),0,6,{m:'g'});
  S.close();
  const pin=at(FLAT(Bx+22+2*22,By+bd*.5,Bz+20+18+(14)%13),0,0,0);
  S.xline([at(K,118,12,6),at(Bo,bw/2,46,bd),pin]);
  S.note(at(K,10,24,6),-40,40,'Your exploit');
  S.note(pin,110,10,'Pin three','the bug');
  S.note(at(FRONT(Bx,By+2,Bz+6),cx+30,-90,14),70,-50,'Shackle','the flag');
  S.note(at(Bo,bw,bh*.7,bd),60,20,'The challenge');
}
};
/* render, fit to content, keep hairlines and labels a constant screen size */
const arts=[...document.querySelectorAll('svg.art')];
const fit=svg=>{const b=svg.querySelector('.root').getBBox(),p=24;svg.setAttribute('viewBox',`${f(b.x-p)} ${f(b.y-p)} ${f(b.width+2*p)} ${f(b.height+2*p)}`)};
const scale=svg=>{const vb=svg.viewBox.baseVal;if(!svg.clientWidth)return;svg.style.setProperty('--k',f(Math.max(vb.width/svg.clientWidth,vb.height/svg.clientHeight)*1000)/1000)};
arts.forEach(svg=>{const S=build(svg);(SCENES[svg.dataset.fig]||SCENES.mach)(S);S.done();svg.setAttribute('preserveAspectRatio','xMidYMid meet');fit(svg);scale(svg)});
const ro=new ResizeObserver(es=>es.forEach(e=>scale(e.target)));arts.forEach(s=>ro.observe(s));
document.fonts&&document.fonts.ready.then(()=>arts.forEach(s=>{fit(s);scale(s)}));
const io=new IntersectionObserver(es=>es.forEach(e=>{if(e.isIntersecting){e.target.classList.add('on');io.unobserve(e.target)}}),{threshold:.3});
requestAnimationFrame(()=>arts.forEach(s=>io.observe(s)));


/* mermaid: mark red (bug) nodes once they are drawn, whatever set the colour */
const isRed=c=>{const m=c&&c.match(/\d+/g);return m&&+m[0]>190&&+m[1]<130&&+m[2]<130};
const markHot=root=>root.querySelectorAll('.mermaid .node').forEach(n=>{const sh=n.querySelector('rect,polygon,path,circle');if(sh&&isRed(getComputedStyle(sh).stroke))n.classList.add('x-hot')});
new MutationObserver(()=>markHot(document)).observe(document.body,{childList:true,subtree:true});
markHot(document);
})();
