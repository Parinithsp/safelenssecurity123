const $=s=>document.querySelector(s),$$=s=>[...document.querySelectorAll(s)];
const esc=s=>s.replace(/[&<>"]/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"}[c]));

/* ---------- Rule engine ---------- */
const TEXT_RULES=[
 {id:"arrest",w:25,t:"Authority and arrest threat",d:"Scammers pose as CBI, police, customs or TRAI officers and claim you are under arrest. No agency conducts “digital arrests”.",re:/digital arrest|arrest warrant|\bcbi\b|narcotics|customs (officer|department)|enforcement directorate|money laundering|\btrai\b|cyber ?crime branch/gi},
 {id:"secret",w:25,t:"Secrecy or isolation demand",d:"Being told to stay on video call or tell no one is a hallmark of digital arrest scams.",re:/do not (tell|disconnect)|don'?t tell|keep (this )?(strictly )?confidential|stay on (the )?(video )?call|do not inform/gi},
 {id:"apk",w:25,t:"App install or remote access request",d:"Malicious apps and remote tools like AnyDesk give attackers control of your phone.",re:/\.apk\b|install (this |the )?app|anydesk|teamviewer|quick ?support|download (the |this )?app/gi},
 {id:"cred",w:20,t:"Asks for sensitive details",d:"Banks and agencies never ask for OTP, PIN, CVV or passwords.",re:/\botp\b|\bpin\b|\bcvv\b|password|aadhaar|pan card|card number|net ?banking/gi},
 {id:"kyc",w:15,t:"Account suspension or KYC pressure",d:"Fake “KYC expired” and “account blocked” notices push you to click a link.",re:/\bkyc\b|account (will be |has been )?(blocked|suspended|frozen)|verify your account|update your (details|account)/gi},
 {id:"urg",w:15,t:"Urgency language",d:"Pressure to act within minutes stops you from thinking.",re:/urgent(ly)?|immediately|within \d+ ?(hours?|hrs?|minutes?|mins?)|last chance|act now|final notice|expires? (today|soon)/gi},
 {id:"money",w:12,t:"Money, fine or prize bait",d:"Unexpected fines, refunds, lotteries and rewards are common hooks.",re:/transfer|\bfine\b|penalty|refund|lottery|prize|reward|cashback|processing fee|you have won/gi},
 {id:"perm",w:30,t:"Risky permission request",d:"Allowing unknown sources, accessibility or screen sharing hands control of your phone to the app.",re:/unknown sources|accessibility (service|permission)|screen ?shar(e|ing)|allow (all )?permissions|grant (all )?permissions/gi}
];
const SHORT=/(bit\.ly|tinyurl\.com|t\.co|goo\.gl|cutt\.ly|is\.gd|rb\.gy|shorturl\.at)$/i;
const BRANDS={sbi:"sbi.co.in",hdfc:"hdfcbank.com",icici:"icicibank.com",paytm:"paytm.com",amazon:"amazon.in",npci:"npci.org.in",irctc:"irctc.co.in",google:"google.com",phonepe:"phonepe.com",axis:"axisbank.com"};
function urlRules(raw){
 let u;try{u=new URL(/^[a-z]+:\/\//i.test(raw)?raw:"http://"+raw)}catch{return[{w:10,t:"Malformed URL",d:"The link could not be parsed, which is unusual for legitimate links."}]}
 const h=u.hostname.toLowerCase(),f=[];
 const add=(w,t,d)=>f.push({w,t,d,src:raw});
 if(/^\d{1,3}(\.\d{1,3}){3}$/.test(h))add(25,"IP address instead of a domain","Legitimate services use domain names, not raw IP addresses.");
 if(SHORT.test(h))add(15,"Shortened link","Short links hide the real destination.");
 if(/^http:\/\//i.test(raw))add(10,"No HTTPS","The connection is not encrypted.");
 if(raw.includes("@"))add(20,"“@” inside the link","Everything before @ is ignored by browsers, which hides the real host.");
 if(h.split(".").length>4)add(10,"Too many subdomains","Attackers stack subdomains to make a fake host look official.");
 if(raw.length>75)add(8,"Very long URL","Long URLs can hide the real destination.");
 if(h.includes("xn--"))add(20,"Punycode lookalike domain","May imitate a known brand using foreign characters.");
 if(/\.(xyz|top|click|zip|loan|work|tk|icu|gq|ml|cf|buzz)$/.test(h))add(15,"Risky domain ending","These endings are heavily used in throwaway scam sites.");
 if(/(login|verify|secure|update|kyc|wallet|reward|claim)/.test(h))add(12,"Sensitive keyword in domain","Words like login or verify are added to look trustworthy.");
 if((h.match(/-/g)||[]).length>=2)add(10,"Many hyphens in domain","Fake domains often chain words with hyphens.");
 if(/\.apk($|\?)/i.test(u.pathname))add(25,"Direct app file download","Apps outside the Play Store or App Store can be malware.");
 if(/(play-?store|playstore|app-?store|googleplay)/.test(h)&&!/^(play\.google\.com|apps\.apple\.com)$/.test(h))add(25,"Fake app store page","The address imitates an app store but is not play.google.com or apps.apple.com.");
 if(/(apkpure|apkmirror|apk-|-apk|apkdownload|modapk|mod-apk)/.test(h))add(20,"Third-party app download site","Apps from unofficial sites skip store security checks.");
 for(const[b,o]of Object.entries(BRANDS)){if(h.includes(b)&&!(h===o||h.endsWith("."+o))){add(20,"Possible brand impersonation","The domain mentions “"+b+"” but is not the official "+o+".");break}}
 return f;
}
function senderRules(s,text){const f=[],m=s.toLowerCase().match(/^[^@\s]+@([^@\s]+)$/);
 if(!m)return s?[{w:10,t:"Sender address looks malformed",d:"Genuine organisations send from a proper email address."}]:f;
 const d=m[1],l=s.split("@")[0].toLowerCase();
 if(/^(gmail|yahoo|outlook|hotmail|rediffmail|proton)\./.test(d)&&/(bank|support|care|police|cbi|official|helpdesk|service|kyc|security|gov)/.test(l))f.push({w:20,t:"Official-sounding name on a free email service",d:"Banks and agencies send from their own domain, not Gmail or Yahoo."});
 for(const[b,o]of Object.entries(BRANDS)){if(d.includes(b)&&!(d===o||d.endsWith("."+o))){f.push({w:25,t:"Sender domain imitates a brand",d:"The address mentions “"+b+"” but is not from "+o+"."});break}}
 if(/\.(xyz|top|click|zip|loan|work|tk|icu|gq|ml|cf|buzz)$/.test(d))f.push({w:15,t:"Sender uses a risky domain ending",d:"Throwaway domains are common in phishing emails."});
 if((d.match(/-/g)||[]).length>=2||/\d{3,}/.test(d))f.push({w:10,t:"Odd characters in sender domain",d:"Long hyphenated or numeric domains are often auto-generated."});
 return f}
function analyze(text,sender){
 const findings=[],ranges=[];
 TEXT_RULES.forEach((r,i)=>{let m,hit=false;r.re.lastIndex=0;
  while((m=r.re.exec(text))){hit=true;ranges.push([m.index,m.index+m[0].length]);if(m.index===r.re.lastIndex)r.re.lastIndex++}
  if(hit)findings.push({w:r.w,t:r.t,d:r.d})});
 const urls=text.match(/(https?:\/\/[^\s<>"']+|\b(?:[a-z0-9-]+\.)+[a-z]{2,}(?:\/[^\s<>"']*)?)/gi)||[];
 const seen=new Set();
 urls.forEach(u=>{if(seen.has(u)||/^\d+\.\d+$/.test(u))return;seen.add(u);
  const i=text.indexOf(u);const fs=urlRules(u);
  if(fs.length)ranges.push([i,i+u.length]);fs.forEach(x=>findings.push(x))});
 if(sender)senderRules(sender,text).forEach(x=>findings.push(x));
 const score=Math.min(100,findings.reduce((a,f)=>a+f.w,0));
 const level=score<25?"Low":score<55?"Medium":"High";
 ranges.sort((a,b)=>a[0]-b[0]);
 let html="",pos=0;
 for(const[s,e]of ranges){if(s<pos)continue;html+=esc(text.slice(pos,s))+"<mark>"+esc(text.slice(s,e))+"</mark>";pos=e}
 html+=esc(text.slice(pos));
 const CAT={"Authority and arrest threat":"Digital arrest","Secrecy or isolation demand":"Digital arrest","App install or remote access request":"Malicious app","Direct app file download":"Malicious app","Risky permission request":"Malicious app","Fake app store page":"Malicious app","Third-party app download site":"Malicious app"};
 const cats={"Phishing":0,"Digital arrest":0,"Malicious app":0};
 findings.forEach(f=>{f.c=CAT[f.t]||"Phishing";cats[f.c]=Math.min(100,cats[f.c]+f.w)});
 const parts=[...seen].map(u=>{try{const x=new URL(/^[a-z]+:\/\//i.test(u)?u:"http://"+u);return{p:x.protocol.replace(":",""),h:x.hostname,tld:x.hostname.split(".").pop(),path:x.pathname+x.search}}catch{return null}}).filter(Boolean);
 return{score,level,findings:findings.sort((a,b)=>b.w-a.w),html,cats,parts,n:text.length,pat:ranges.length};
}
const ADVICE={
 High:["Do not reply, click, call back or install anything.","Never share OTP, PIN, Aadhaar or card details.","Block the sender and report it at cybercrime.gov.in or call 1930.","If money was sent, call your bank immediately."],
 Medium:["Do not click links. Open the official app or website yourself.","Verify by calling the organisation’s number printed on its official website.","Ask a family member before acting."],
 Low:["No strong warning signs were found, but rule-based checks can miss things.","Still avoid sharing OTPs or passwords and verify unexpected requests."]
};
const COL={Low:"var(--low)",Medium:"var(--med)",High:"var(--high)"};
/* ---------- Browser live checks (no backend needed) ---------- */
const SLD=new Set(["co","com","org","net","gov","ac","edu","nic","res"]);
function regDomain(h){const p=h.split("."),n=p.length;if(n<=2)return h;return(p[n-1].length===2&&SLD.has(p[n-2]))?p.slice(-3).join("."):p.slice(-2).join(".")}
const doh=async(name,type)=>{const r=await fetch("https://cloudflare-dns.com/dns-query?name="+encodeURIComponent(name)+"&type="+type,{headers:{accept:"application/dns-json"}});if(!r.ok)throw new Error("DoH "+r.status);return r.json()};
async function ageDays(host){const r=await fetch("https://rdap.org/domain/"+regDomain(host));if(!r.ok)return null;const j=await r.json();const e=(j.events||[]).find(x=>x.eventAction==="registration");return e?Math.floor((Date.now()-Date.parse(e.eventDate))/864e5):null}
function parseMail(raw){
 const t=raw.replace(/\r\n/g,"\n"),i=t.indexOf("\n\n");if(i<0)return null;
 const head=t.slice(0,i).replace(/\n[ \t]+/g," "),body=t.slice(i+2);
 if((head.match(/^(received|from|return-path|delivered-to|subject|message-id|authentication-results|date|to):/gim)||[]).length<2)return null;
 const H={};head.replace(/^([\w-]+):[ \t]*(.*)$/gm,(m,k,v)=>{k=k.toLowerCase();(H[k]=H[k]||[]).push(v)});
 const addr=v=>((v||"").match(/[^<>\s"]+@[^<>\s"]+/)||[""])[0].toLowerCase();
 const from=(H.from||[""])[0],auth={},links=[],mism=[];
 ((H["authentication-results"]||[]).join(" ")+" "+(H["received-spf"]||[]).join(" ")).replace(/\b(spf|dkim|dmarc)\s*=\s*(\w+)/gi,(m,k,v)=>{k=k.toLowerCase();auth[k]=auth[k]||v.toLowerCase()});
 if(!auth.spf){const m=(H["received-spf"]||[""])[0].match(/^\s*(pass|fail|softfail|neutral|none)\b/i);if(m)auth.spf=m[1].toLowerCase()}
 body.replace(/<a\s[^>]*href=["']([^"']+)["'][^>]*>([\s\S]*?)<\/a>/gi,(m,href,lab)=>{links.push(href);lab=lab.replace(/<[^>]+>/g,"").trim();
  if(/^(https?:\/\/)?[\w-]+(\.[\w-]+)+/i.test(lab)){try{const a=new URL(/:\/\//.test(lab)?lab:"http://"+lab).hostname,b=new URL(href).hostname;if(regDomain(a)!==regDomain(b))mism.push([lab,href])}catch{}}});
 return{from:addr(from),name:from.replace(/<.*>/,"").replace(/"/g,"").trim(),reply:addr((H["reply-to"]||[""])[0]),ret:addr((H["return-path"]||[""])[0]),auth,mism,links,body:body.replace(/<[^>]+>/g," ")}}
function mailFindings(m){const f=[],P=(w,t,d)=>f.push({w,t,d,c:"Phishing"}),dm=a=>a.split("@")[1]||"",fd=dm(m.from);
 [["spf",25],["dkim",20],["dmarc",25]].forEach(([k,w])=>{const v=m.auth[k];if(["fail","softfail","none","permerror","temperror"].includes(v))P(["fail","permerror"].includes(v)?w:12,k.toUpperCase()+" check "+v,"The receiving mail server could not verify the sender with "+k.toUpperCase()+", so the “From” address may be forged.")});
 if(m.reply&&regDomain(dm(m.reply))!==regDomain(fd))P(15,"Reply-To differs from sender","Replies go to a different domain than the one shown in “From”.");
 if(m.ret&&fd&&regDomain(dm(m.ret))!==regDomain(fd))P(8,"Return-Path differs from sender","The real sending domain differs from the displayed one (also seen in some mailing lists).");
 const nm=m.name.toLowerCase().replace(/\s/g,"");
 for(const[b,o]of Object.entries(BRANDS)){if(nm.includes(b)&&fd&&!(fd===o||fd.endsWith("."+o))){P(25,"Display name claims a brand","The sender name mentions “"+b+"” but the address is from "+fd+".");break}}
 m.mism.slice(0,3).forEach(([l,h])=>P(25,"Link text does not match its destination","The email shows “"+l+"” but the link goes to "+h+"."));
 return f}
async function deepBrowser(r,text,sender,mail){
 const checks=[],add=[],notes=[];let fail=0;
 const C=(scope,name,status,detail,w=0,t,c="Phishing")=>{checks.push({scope,name,status,detail});if(w)add.push({w,t:t||name,d:detail,c})};
 const T=async fn=>{try{return await fn()}catch{fail++}};
 const age=(sc,a,label)=>{if(a==null)return;if(a<30)C(sc,label,"bad","Registered only "+a+" day(s) ago. Scam sites are usually brand new.",a<7?30:22,"Newly registered domain");else if(a<180)C(sc,label,"warn","Registered "+a+" days ago.",8,"Recently registered domain");else C(sc,label,"ok",a>=365?"Registered about "+Math.floor(a/365)+" year(s) ago.":"Registered "+a+" days ago.")};
 if(mail){add.push(...mailFindings(mail));notes.push(Object.keys(mail.auth).length?"Full email source detected: SPF, DKIM, DMARC and header checks were applied.":"No SPF, DKIM or DMARC results were found in the headers, so sender authentication could not be judged.")}
 const hosts=[...new Set((r.parts||[]).map(p=>p.h))].filter(h=>!/^\d+(\.\d+){3}$/.test(h)).slice(0,3);
 const has=(d,tag)=>!!(d&&d.Answer&&d.Answer.some(x=>String(x.data).toLowerCase().includes(tag)));
 await Promise.all([...hosts.map(async h=>{
   const d=await T(()=>doh(h,"A"));
   if(d){if(d.Status===3){C(h,"DNS","bad","This domain does not exist (or has been taken down).",20,"Domain does not resolve");return}
    if(d.Answer&&d.Answer.length)C(h,"DNS","ok","The domain resolves on the public internet.");else C(h,"DNS","warn","The domain has no address records.",10,"Domain has no address records")}
   age(h,await T(()=>ageDays(h)),"Domain age")}),
  (async()=>{if(!sender||!sender.includes("@"))return;const dom=sender.split("@").pop().toLowerCase();
   const[mx,tx,dm]=await Promise.all([T(()=>doh(dom,"MX")),T(()=>doh(dom,"TXT")),T(()=>doh("_dmarc."+dom,"TXT"))]);
   if(mx&&mx.Status===3){C(dom,"Sender domain","bad","The sender’s domain does not exist, so the address is fake.",30,"Sender domain does not exist");return}
   if(mx){const ok=!!(mx.Answer&&mx.Answer.some(x=>x.type===15));C(dom,"Mail servers",ok?"ok":"warn",ok?"The domain can receive mail.":"No mail servers are set up for this domain.",ok?0:15,"Sender domain has no mail servers")}
   if(tx&&dm){const sp=has(tx,"v=spf1"),dr=has(dm,"v=dmarc1");C(dom,"SPF / DMARC records",sp&&dr?"ok":"warn","SPF "+(sp?"present":"missing")+", DMARC "+(dr?"present":"missing")+". Big brands publish both.")}
   age(dom,await T(()=>ageDays(dom)),"Sender domain age")})()]);
 if(fail)notes.push("Some live lookups could not be reached from this browser (offline or blocked). Results use the checks that completed.");
 r.findings=[...r.findings,...add].sort((a,b)=>b.w-a.w);r.cats={...r.cats};add.forEach(f=>{r.cats[f.c]=Math.min(100,(r.cats[f.c]||0)+f.w)});
 r.score=Math.min(100,r.findings.reduce((a,f)=>a+f.w,0));r.level=r.score<25?"Low":r.score<55?"Medium":"High";
 Object.assign(r,{checks,notes,mode:"browser",offline:false});return r}
async function deep(r,text,sender,mail){
 if(/^https?:$/.test(location.protocol)){try{const h=await fetch("/api/health");if(h.ok&&(await h.json()).ok)return deepServer(r,text,sender)}catch{}}
 return deepBrowser(r,text,sender,mail)}
/* ---------- end browser live checks ---------- */
const ST={ok:"Low",warn:"Medium",bad:"High",skip:""};
/* Ask the Python backend for the full analysis (live DNS, domain age, TLS, redirects, blocklists, email headers).
   If the server is not running, keep the built-in rule result and say so. */
async function deepServer(r,text,sender){
 const ctl=new AbortController(),tm=setTimeout(()=>ctl.abort(),30000);
 try{const res=await fetch("/api/analyze",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({text,sender}),signal:ctl.signal});
  if(!res.ok)throw new Error((await res.json()).error||res.status);
  const d=await res.json();Object.assign(r,{score:d.score,level:d.level,findings:d.findings,cats:d.cats,checks:d.checks,notes:d.notes,mode:d.mode});
 }catch(e){r.offline=true;r.err=String(e.message||e)}finally{clearTimeout(tm)}
 return r}
function render(r,el=$("#res")){
 const ang=-90+r.score*1.8;
 el.innerHTML=`<div class="gauge"><svg viewBox="0 0 300 175" role="img" aria-label="Risk score ${r.score} out of 100">
 <path class="arc" d="M30 150A120 120 0 0 1 270 150" stroke="var(--line)"/>
 <path class="arc" id="fill" d="M30 150A120 120 0 0 1 270 150" stroke="${COL[r.level]}" stroke-dasharray="377" stroke-dashoffset="377" style="transition:stroke-dashoffset 1s ease"/>
 <g class="needle" id="nd" style="transform:rotate(-90deg)"><path d="M150 150 150 52" stroke="var(--ink)" stroke-width="4" stroke-linecap="round"/></g><circle cx="150" cy="150" r="9" fill="var(--ink)"/></svg>
 <div class="score" id="sc">0</div><div class="badge ${r.level}">${r.level} risk</div></div>
 <div class="cats">${Object.entries(r.cats).map(([k,v])=>`<div><span>${k}</span><i><u style="width:${Math.min(100,v)}%"></u></i><em>${v}</em></div>`).join("")}</div>
 <ol class="steps"><li><b>Input</b>${r.n} characters received</li><li><b>Preprocessing</b>${r.cleaned?"Defanged links and extra spaces cleaned. ":"No cleanup needed. "}${r.parts.length} URL(s) split into parts</li><li><b>Threat analysis</b>${r.pat} suspicious pattern(s) matched</li><li><b>Risk score</b>${r.score} out of 100, so ${r.level.toLowerCase()} risk</li></ol>
 ${r.parts.length?`<div style="overflow-x:auto"><table><tr><th>Protocol</th><th>Host</th><th>Ending</th><th>Path</th></tr>${r.parts.map(p=>`<tr><td>${esc(p.p)}</td><td>${esc(p.h)}</td><td>.${esc(p.tld)}</td><td>${esc(p.path.slice(0,40))}</td></tr>`).join("")}</table></div>`:""}
 ${r.offline?'<p class="alert" style="margin:16px 0 0;font-size:14px">The backend did not respond, so only the built-in rule checks ran. Start it with python app.py for live checks.</p>':""}
 ${(r.checks||[]).length?`<h2 style="font-size:18px;margin-top:22px">Live checks</h2><div style="overflow-x:auto"><table>${r.checks.map(c=>`<tr><td>${esc(c.scope)}</td><td>${esc(c.name)}</td><td><span class="badge ${ST[c.status]}" style="margin:0;padding:1px 10px;font-size:12px">${c.status}</span></td><td>${esc(c.detail)}</td></tr>`).join("")}</table></div>`:""}
 ${(r.notes||[]).length?`<p style="color:var(--muted);font-size:13px">${r.notes.map(esc).join(" ")}</p>`:""}
 <h2 style="font-size:18px;margin-top:22px">What we noticed</h2><div class="hl">${r.html}</div>
 ${r.findings.length?r.findings.map((f,i)=>`<div class="flag" style="--i:${i};border-color:${f.w>=20?"var(--high)":"var(--med)"}"><span class="w">+${f.w}</span><b>${f.t} <small style="color:var(--muted);font-weight:400">(${f.c})</small></b><span>${f.d}</span></div>`).join(""):'<p class="empty" style="padding:10px">No known warning signs were detected.</p>'}
 <h2 style="font-size:18px;margin-top:20px">What to do</h2><ul class="tips">${ADVICE[r.level].map(a=>`<li>${a}</li>`).join("")}</ul>`;
 requestAnimationFrame(()=>requestAnimationFrame(()=>{
  el.querySelector("#fill").style.strokeDashoffset=377-377*r.score/100;el.querySelector("#nd").style.transform=`rotate(${ang}deg)`;
  let n=0;const t=setInterval(()=>{n+=Math.max(1,Math.round(r.score/30));if(n>=r.score){n=r.score;clearInterval(t)}el.querySelector("#sc").textContent=n},30)}));
}
/* ---------- History (per-viewer convenience) ---------- */
let hist=[];try{hist=JSON.parse(localStorage.getItem("sl_hist")||"[]")}catch{}
function saveHist(text,r){hist.unshift({t:text.slice(0,60),s:r.score,l:r.level});hist=hist.slice(0,5);try{localStorage.setItem("sl_hist",JSON.stringify(hist))}catch{}drawHist()}
function drawHist(){$("#hist").innerHTML=hist.length?`<b style="font-size:14px">Recent checks</b><table>${hist.map(h=>`<tr><td>${esc(h.t)}…</td><td><span class="badge ${h.l}" style="margin:0;padding:2px 10px;font-size:13px">${h.s}</span></td></tr>`).join("")}</table>`:""}
$("#go").onclick=async()=>{const v=$("#inp").value.trim();if(!v){$("#res").innerHTML='<div class="empty">Paste a message or link first, then select Analyze.</div>';return}
 const mail=parseMail(v),src=mail?mail.body+" "+mail.links.join(" "):v;           // a pasted email source: analyse the body, not the header noise
 const c=src.replace(/hxxp/gi,"http").replace(/\[\.\]|\(\.\)|\(dot\)/gi,".").replace(/[ \t]+/g," ");
 const sd=$("#snd").value.trim()||(mail?mail.from:"");
 const r=analyze(c,sd);r.cleaned=c!==src;                      // instant local result, also the offline fallback
 const still=matchMedia("(prefers-reduced-motion:reduce)").matches;
 $("#res").innerHTML=`<div class="scan">${still?"":'<div class="beam"></div>'}<p>Running rule checks and live lookups…</p></div>`;
 await Promise.all([deep(r,v,sd,mail),new Promise(ok=>setTimeout(ok,still?0:1100))]);
 render(r);saveHist(c,r)};
$("#clr").onclick=()=>{$("#inp").value="";$("#snd").value="";$("#res").innerHTML='<div class="empty">Your risk score and findings will appear here.</div>'};
const SAMPLES=[
 "This is Officer Rathore from CBI Mumbai. A parcel in your name contains narcotics and an arrest warrant has been issued. You are under digital arrest. Stay on the video call and do not tell anyone. Transfer a fine of Rs 85,000 immediately to clear your name.",
 "Dear customer, your SBI account will be blocked today. Complete KYC within 2 hours: http://sbi-kyc-verify.xyz/login and share the OTP received.",
 "Your electricity bill is overdue. Install our app to pay and avoid disconnection: http://192.168.44.12/BillPay.apk",
 "Hi, I'm running 10 minutes late. Let's meet at the cafe near the library at 5. See you soon!",
 "Dear Customer, we detected unusual activity on your HDFC account. Verify your identity within 24 hours to avoid suspension: https://hdfcbank-secure.top/verify"];
const SND={4:"support.hdfc@gmail.com"};
$$("[data-s]").forEach(b=>b.onclick=()=>{$("#snd").value=SND[b.dataset.s]||"";$("#inp").value=SAMPLES[b.dataset.s];$("#go").click()});

/* ---------- Library ---------- */
const LIB=[
 {t:"Phishing",s:"Fake emails, SMS or websites that copy trusted brands to steal logins and card details.",
  h:["Contact: an SMS, email or WhatsApp message arrives that looks like your bank, courier or a government service.","Hook: it says your account is blocked, a refund is waiting or a payment failed.","Pressure: a short deadline pushes you to tap the link before you think.","Capture: a copy of the real login page collects your ID, password, card number and OTP.","Cash out: the attacker uses your OTP to log in or pay within minutes."],
  f:["Sender address or domain slightly off","Link goes to a different site than the text suggests","Pressure to “verify” or “update” immediately","Generic greeting and spelling errors"],
  e:["Dear customer, your HDFC account is suspended. Update KYC today: http://hdfc-kyc-update.top/login","Income Tax refund of Rs 18,540 is pending. Claim within 24 hours: http://incometax-refund.click","Your UPI payment failed. Re-enter your card number and OTP to retry: http://paytm-help-center.xyz"],
  a:["Type the official address yourself or use the official app","Check the exact domain, not just the padlock","Never enter OTP or PIN on a page you reached from a message","Report to the brand and cybercrime.gov.in"]},
 {t:"Digital arrest scams",s:"Fraudsters pose as police or CBI on video call, claim you are implicated in a crime and demand money to “settle” the case.",
  h:["Contact: a call or message says a parcel, SIM or Aadhaar of yours is linked to a crime.","Transfer: the call moves to a video app, with a fake police station or court in the background.","Isolation: you are told you are under “digital arrest” and must stay on camera and tell no one.","Proof: fake warrants, ID cards and case numbers are sent to look official.","Payment: you are asked to move your savings to a “verification” account to prove your innocence."],
  f:["Caller claims you are under “digital arrest”","Told to stay on camera and tell no one","Asked to move money to a “safe” or “RBI” account","Fake uniforms, ID cards and official-looking backgrounds"],
  e:["This is CBI. A parcel in your name has drugs. You are under digital arrest. Stay on video call and tell no one.","TRAI notice: your SIM will be blocked in 2 hours for illegal activity. Press 1 to speak to an officer.","Your Aadhaar is linked to a money laundering case. Transfer Rs 2 lakh to the verification account to avoid arrest."],
  a:["Hang up. “Digital arrest” does not exist in Indian law","Never stay on a video call with an unknown “officer”","Tell a family member immediately, whatever the caller says","Call 1930 and report at cybercrime.gov.in"]},
 {t:"Malicious applications",s:"Apps that misuse permissions to read SMS, record the screen or give attackers remote control.",
  h:["Lure: a link on SMS or WhatsApp offers a bill payment, KYC, courier or reward app.","Install: you are asked to allow installs from unknown sources.","Permissions: the app asks for SMS, accessibility or screen-sharing access.","Takeover: it reads OTPs, records the screen or lets the attacker control the phone.","Drain: money is moved out of your bank apps without your knowledge."],
  f:["Installed from a link or WhatsApp, not the store","Asks for SMS, accessibility or screen-share access","Impersonates a bank, courier or government app","Very new app with few reviews"],
  e:["Your parcel is held. Install the tracking app to release it: http://courier-track.click/Track.apk","Your electricity will be cut tonight. Download the BillPay app to pay: http://192.168.44.12/BillPay.apk","Bank support: install AnyDesk so we can fix your account."],
  a:["Install only from Play Store or App Store","Never enable “unknown sources” for a stranger","Review app permissions and remove ones that look excessive","Remove unknown apps and run Play Protect"]}];
const sec=(h,l)=>`<h4>${h}</h4><ul class="tips">${l.map(i=>`<li>${i}</li>`).join("")}</ul>`;
$("#lib").innerHTML=LIB.map(x=>`<details class="panel"><summary>${x.t}</summary><p style="color:var(--muted)">${x.s}</p><h4>How it works</h4><ol class="steps">${x.h.map(i=>{const k=i.indexOf(": ");return`<li><b>${i.slice(0,k)}</b>${i.slice(k+2)}</li>`}).join("")}</ol>${sec("Warning signs",x.f)}<h4>Example messages (illustrative)</h4>${x.e.map(t=>`<p class="ex">${t}</p>`).join("")}${sec("How to prevent it",x.a)}</details>`).join("");

/* ---------- Learn ---------- */
const TAC=[["Authority","“This is the CBI. This is your bank’s security team.”","Real agencies never demand money or secrecy by phone. Hang up and call the number on their official website."],["Urgency","“Pay within 2 hours or your account is blocked.”","Deadlines exist to stop you thinking. Slow down on purpose."],["Fear","“A case has been registered against you.”","Fear shuts down judgement. Ask yourself how a stranger could have your case file."],["Greed","“You have won a prize. Pay a small fee to claim it.”","Genuine prizes never ask you to pay first."],["Isolation","“Do not tell your family. Stay on the call.”","Secrecy is the scammer’s shield. Tell someone you trust straight away."]];
const RULES=[["Pause","Take two minutes before you reply, click or pay. Scams fall apart when you give them time."],["Verify","Contact the organisation through its official app, website or the number printed on your card, never through the message."],["Report","Call 1930 or use cybercrime.gov.in. Early reports give banks the best chance to freeze money."]];
const HAB=["Turn on two-step login for email and banking apps","Never share OTP, PIN or CVV with anyone","Install apps only from the Play Store or App Store","Call back on the official number before acting on any call","Use a different password for every important account","Keep your phone and apps updated","Set UPI and card limits and turn on transaction alerts","Know the helpline 1930 and the portal cybercrime.gov.in","Talk to your family, especially elders, about these scams"];
$("#ln").innerHTML=`<div class="panel"><h2 style="font-size:22px">Why people fall for scams</h2><p style="color:var(--muted);margin:0 0 14px">Scammers rarely hack your phone first. They work on your emotions. Five tactics appear again and again.</p><div class="cards" style="grid-template-columns:repeat(auto-fit,minmax(230px,1fr))">${TAC.map(t=>`<div class="tac"><h4>${t[0]}</h4><p class="ex">${t[1]}</p><p>${t[2]}</p></div>`).join("")}</div></div>
<div class="panel" style="margin-top:22px"><h2 style="font-size:22px">Pause, verify, report</h2><ol class="steps">${RULES.map(r=>`<li><b>${r[0]}</b>${r[1]}</li>`).join("")}</ol><p style="margin:10px 0 0"><b>Three questions before you act:</b> Who contacted me? Why is there a rush? What do they want from me?</p></div>
<div class="panel" style="margin-top:22px"><h2 style="font-size:22px">Build your safety habits</h2><p style="color:var(--muted);margin:0 0 10px">Tick what you already do. The list shows what to set up next.</p>${HAB.map(h=>`<label class="hab"><input type="checkbox"><span>${h}</span></label>`).join("")}<div class="bar" style="margin-top:14px"><i id="hb" style="width:0"></i></div><p id="ht" aria-live="polite" style="margin:0"></p></div>`;
function habs(){const c=$$("#ln .hab input"),n=c.filter(x=>x.checked).length,left=HAB.filter((h,i)=>!c[i].checked);
 $("#hb").style.width=n/HAB.length*100+"%";$("#ht").innerHTML=`<b>${n} of ${HAB.length} habits in place.</b> ${left.length?"Next: "+left.slice(0,2).join("; ")+".":"You have covered every habit. Keep it up and share it."}`}
$$("#ln .hab input").forEach(x=>x.onchange=habs);habs();

/* ---------- Quiz ---------- */
const Q=[
 {q:"A video caller in uniform says you are under “digital arrest” and must stay on camera. What do you do?",o:["Cooperate so it does not get worse","Hang up and call 1930","Ask them to send an official letter on WhatsApp"],a:1,w:"No Indian agency arrests people over video call. Disconnect and report."},
 {q:"An SMS says your bank KYC expires today and includes a link. What is safest?",o:["Tap the link and update quickly","Open the bank’s official app yourself","Forward it to friends as a warning"],a:1,w:"Always go to the official app or site. Links in SMS can be spoofed."},
 {q:"Which URL is most likely the real State Bank of India?",o:["sbi-secure-login.top","onlinesbi.sbi.co.in","sbi.co.in.verify-kyc.com"],a:1,w:"Only the part just before the final domain ending matters. Option 3 belongs to verify-kyc.com."},
 {q:"A courier asks you to install an APK file to track your parcel. You…",o:["Install it, parcels are important","Refuse and contact the courier through its website","Install it but deny all permissions"],a:1,w:"Apps outside official stores are a common malware route."},
 {q:"Someone from “bank support” asks for the OTP to cancel a payment. You…",o:["Share it, they already know your name","Never share it with anyone","Share only the last 3 digits"],a:1,w:"An OTP is for authorising payments. Genuine staff never need it."},
 {q:"You already sent money to a scammer 20 minutes ago. First move?",o:["Wait for them to call back","Call your bank and 1930 immediately","Post about it on social media"],a:1,w:"Quick reporting lets banks try to freeze the transfer."}];
Q.push({q:"An email from support.hdfc@gmail.com asks you to verify your account. What stands out?",o:["Nothing, it mentions HDFC","A bank would not write from a free Gmail address","Gmail is more secure than bank email"],a:1,w:"Banks send from their own domain. Official names on free email services are a red flag."},
 {q:"A new app asks for Accessibility and screen-sharing access to “verify” you. You…",o:["Allow it, otherwise it will not work","Deny it, uninstall the app and run Play Protect","Allow only screen sharing"],a:1,w:"These permissions let an app read OTPs and control your phone."},
 {q:"A friend’s WhatsApp suddenly asks you for urgent money. First step?",o:["Send a small amount to be safe","Call your friend on their usual number","Reply asking for their UPI ID"],a:1,w:"Hijacked accounts are common. Confirm through a separate channel."});
let qi=0,qs=0;
function drawQ(){
 const b=$("#qbox");
 if(qi>=Q.length){const p=Math.round(qs/Q.length*100);b.innerHTML=`<h2>You scored ${qs} / ${Q.length}</h2><p class="lead">${p>=80?"Sharp instincts. Share what you know with family.":p>=50?"A good start. Review the scam library and try again.":"Scammers rely on gaps like these. Read the scam library, then retry."}</p><button class="btn" id="rq">Retake quiz</button>`;$("#rq").onclick=()=>{qi=qs=0;drawQ()};return}
 const q=Q[qi];
 b.innerHTML=`<div class="bar"><i style="width:${qi/Q.length*100}%"></i></div><b>Question ${qi+1} of ${Q.length}</b><h2 style="font-size:20px;margin-top:6px">${q.q}</h2>${q.o.map((o,i)=>`<button class="opt" data-i="${i}">${o}</button>`).join("")}<div id="fb"></div>`;
 $$(".opt").forEach(btn=>btn.onclick=()=>{const i=+btn.dataset.i;$$(".opt").forEach(x=>x.disabled=true);
  $$(".opt")[q.a].classList.add("ok");if(i!==q.a)btn.classList.add("no");else qs++;
  $("#fb").innerHTML=`<p class="why"><b>${i===q.a?"Correct.":"Not quite."}</b> ${q.w}</p><button class="btn" id="nx">${qi===Q.length-1?"See score":"Next question"}</button>`;
  $("#nx").onclick=()=>{qi++;drawQ()}});
}
/* ---------- Navigation via hash ---------- */
function show(){const v=["check","url","learn","library","quiz","help","about"].includes(location.hash.slice(1))?location.hash.slice(1):"check";
 $$(".view").forEach(s=>s.classList.toggle("on",s.id===v));$$("nav button").forEach(b=>b.setAttribute("aria-selected",b.dataset.v===v))}
$$("nav button").forEach(b=>b.onclick=()=>{location.hash=b.dataset.v});
addEventListener("hashchange",show);show();drawQ();drawHist();
$("#ugo").onclick=async()=>{const v=$("#uin").value.trim();if(!v){$("#ures").innerHTML='<div class="empty">Paste a link first, then select Check link.</div>';return}$("#ures").innerHTML='<div class="empty">Checking the link…</div>';const r=analyze(v);await deep(r,v,"");render(r,$("#ures"))};
$$("[data-u]").forEach(b=>b.onclick=()=>{$("#uin").value=b.dataset.u;$("#ugo").click()});
$("#uin").addEventListener("keydown",e=>{if(e.key==="Enter")$("#ugo").click()});
/* ---------- Spatial layer: pointer parallax, panel tilt, theme ---------- */
const root=document.documentElement,calm=matchMedia("(prefers-reduced-motion:reduce)").matches;
$("#th").onclick=()=>{const d=root.dataset.theme?root.dataset.theme==="dark":matchMedia("(prefers-color-scheme:dark)").matches;root.dataset.theme=d?"light":"dark"};
if(matchMedia("(hover:hover) and (pointer:fine)").matches&&!calm){
 let cur=null;
 const rest=p=>{p.style.transform="";p.style.setProperty("--tx",0);p.style.setProperty("--ty",0)};
 addEventListener("pointermove",e=>{
  document.body.style.setProperty("--bx",(e.clientX/innerWidth-.5).toFixed(3));
  document.body.style.setProperty("--by",(e.clientY/innerHeight-.5).toFixed(3));
  const p=e.target.closest&&e.target.closest(".panel");
  if(cur&&cur!==p)rest(cur);cur=p;
  if(!p)return;
  if(e.target.closest("textarea")){rest(p);return}
  const r=p.getBoundingClientRect(),x=(e.clientX-r.left)/r.width,y=(e.clientY-r.top)/r.height;
  p.style.setProperty("--mx",(x*100).toFixed(1)+"%");p.style.setProperty("--my",(y*100).toFixed(1)+"%");
  p.style.setProperty("--tx",((x-.5)*2).toFixed(2));p.style.setProperty("--ty",((y-.5)*2).toFixed(2));
  p.style.transform=`perspective(1200px) rotateX(${((.5-y)*3).toFixed(2)}deg) rotateY(${((x-.5)*3.5).toFixed(2)}deg)`;
 });
 root.addEventListener("mouseleave",()=>{if(cur)rest(cur);cur=null});
}
