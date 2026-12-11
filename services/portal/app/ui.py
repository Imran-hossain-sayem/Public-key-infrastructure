"""Shared layout for the Dhrubotara portal (Phase 9a; polish B-38). Server-rendered HTML with small progressive
enhancements in /static/portal.js (every page still works without JavaScript).

nginx sends Content-Security-Policy "default-src 'self'": no inline style or script is allowed, so every style is in
/static/portal.css, every script in /static/portal.js, and elements are styled by class. Icons are inline SVG markup
(no script). All text from users or files goes through esc().
"""
import html

from app.store import ROLES

esc = html.escape

# Icons: 24x24 outline paths drawn for this site, coloured by currentColor.
ICONS = {
    "home": '<path d="M3 11 12 4l9 7"/><path d="M5 10v10h5v-6h4v6h5V10"/>',
    "info": '<circle cx="12" cy="12" r="9"/><path d="M12 11v6M12 7.5v.5"/>',
    "check-file": '<path d="M14 3H6v18h12V7z"/><path d="M14 3v4h4"/><path d="m9 14 2 2 4-4"/>',
    "map": '<path d="M12 21s-7-6.2-7-11.5A7 7 0 0 1 19 9.5C19 14.8 12 21 12 21z"/><circle cx="12" cy="9.5" r="2.5"/>',
    "award": '<circle cx="12" cy="9" r="5.5"/><path d="m8.5 13.5-1.5 7.5 5-2.5 5 2.5-1.5-7.5"/>',
    "book": '<path d="M4 5a2 2 0 0 1 2-2h13v16H6a2 2 0 0 0-2 2z"/><path d="M4 19V5"/><path d="M8 7h7M8 11h7"/>',
    "clipboard": '<rect x="5" y="4" width="14" height="17" rx="2"/><path d="M9 4V3h6v1"/><path d="m9 13 2 2 4-4"/>',
    "shield": '<path d="M12 3 4 6v6c0 4.5 3.4 8.2 8 9 4.6-.8 8-4.5 8-9V6z"/><path d="m8.5 12 2.5 2.5 4.5-5"/>',
    "lock": '<rect x="5" y="10.5" width="14" height="10" rx="2"/><path d="M8 10.5V7a4 4 0 0 1 8 0v3.5"/>',
    "login": '<path d="M14 4h4a2 2 0 0 1 2 2v12a2 2 0 0 1-2 2h-4"/><path d="M10 16l4-4-4-4M14 12H4"/>',
    "logout": '<path d="M10 4H6a2 2 0 0 0-2 2v12a2 2 0 0 0 2 2h4"/><path d="m15 16 4-4-4-4M19 12H9"/>',
    "user-plus": '<circle cx="9" cy="8" r="4"/><path d="M2 21a7 7 0 0 1 14 0"/><path d="M19 8v6M16 11h6"/>',
    "user": '<circle cx="12" cy="8" r="4"/><path d="M4 21a8 8 0 0 1 16 0"/>',
    "users": '<circle cx="9" cy="8" r="3.5"/><path d="M2.5 20a6.5 6.5 0 0 1 13 0"/><path d="M16 4.5a3.5 3.5 0 0 1 0 7M18 14a6.5 6.5 0 0 1 3.5 6"/>',
    "stethoscope": '<path d="M6 3v6a4 4 0 0 0 8 0V3"/><path d="M10 13v2a5 5 0 0 0 10 0v-2"/><circle cx="20" cy="11" r="2"/>',
    "flask": '<path d="M9 3h6M10 3v6L4.5 19a1.5 1.5 0 0 0 1.3 2h12.4a1.5 1.5 0 0 0 1.3-2L14 9V3"/><path d="M7 15h10"/>',
    "building": '<rect x="4" y="3" width="16" height="18" rx="1.5"/><path d="M9 7h2M13 7h2M9 11h2M13 11h2M9 15h2M13 15h2M10 21v-3h4v3"/>',
    "upload": '<path d="M12 15V4M7.5 8.5 12 4l4.5 4.5"/><path d="M4 15v4a1 1 0 0 0 1 1h14a1 1 0 0 0 1-1v-4"/>',
    "download": '<path d="M12 4v11M7.5 10.5 12 15l4.5-4.5"/><path d="M4 15v4a1 1 0 0 0 1 1h14a1 1 0 0 0 1-1v-4"/>',
    "check-circle": '<circle cx="12" cy="12" r="9"/><path d="m8 12 3 3 5-6"/>',
    "x-circle": '<circle cx="12" cy="12" r="9"/><path d="m9 9 6 6M15 9l-6 6"/>',
    "alert": '<path d="M12 3 2 20h20z"/><path d="M12 10v4.5M12 17.5v.5"/>',
    "share": '<circle cx="18" cy="5" r="2.5"/><circle cx="6" cy="12" r="2.5"/><circle cx="18" cy="19" r="2.5"/><path d="m8.3 10.8 7.4-4.4M8.3 13.2l7.4 4.4"/>',
    "key": '<circle cx="8" cy="15" r="4"/><path d="m10.8 12.2 9.2-9.2M16 7l2.5 2.5M14 9l2 2"/>',
    "server": '<rect x="3" y="4" width="18" height="7" rx="1.5"/><rect x="3" y="13" width="18" height="7" rx="1.5"/><path d="M7 7.5h.01M7 16.5h.01"/>',
    "activity": '<path d="M3 12h4l3-8 4 16 3-8h4"/>',
    "dashboard": '<rect x="3" y="3" width="8" height="8" rx="1.5"/><rect x="13" y="3" width="8" height="5" rx="1.5"/><rect x="13" y="10" width="8" height="11" rx="1.5"/><rect x="3" y="13" width="8" height="8" rx="1.5"/>',
    "signature": '<path d="M3 17c3-5 5-9 7-9 3 0-2 9 1 9 2 0 3-4 5-4s1 4 3 4"/><path d="M3 21h18"/>',
    "search": '<circle cx="11" cy="11" r="6.5"/><path d="m20 20-4.3-4.3"/>',
    "copy": '<rect x="8" y="8" width="12" height="12" rx="2"/><path d="M16 8V5a1 1 0 0 0-1-1H5a1 1 0 0 0-1 1v10a1 1 0 0 0 1 1h3"/>',
    "menu": '<path d="M4 6h16M4 12h16M4 18h16"/>',
    "arrow": '<path d="M5 12h14M13 6l6 6-6 6"/>',
    "clock": '<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/>',
    "file": '<path d="M14 3H6v18h12V7z"/><path d="M14 3v4h4"/><path d="M9 13h6M9 17h4"/>',
}


def icon(name: str, cls: str = "") -> str:
    return (f'<svg class="ic{" " + cls if cls else ""}" viewBox="0 0 24 24" fill="none" stroke="currentColor" '
            f'stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">{ICONS[name]}</svg>')


_MARK = ('<rect width="40" height="40" rx="10" fill="#16213a"/>'
         '<path d="M20 8 10 11.5v7.3c0 6 4.3 10.9 10 12.2 5.7-1.3 10-6.2 10-12.2v-7.3z" fill="#1e5aa8"/>'
         '<path d="m15 20 3.6 3.6L25.5 16" fill="none" stroke="#fff" stroke-width="2.6" stroke-linecap="round" '
         'stroke-linejoin="round"/>')
LOGO = f'<svg class="logo" viewBox="0 0 40 40" aria-hidden="true">{_MARK}</svg>'
FAVICON = f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 40 40">{_MARK}</svg>'

CSS = """
:root{--ink:#16213a;--ink2:#4a5672;--line:#e3e7ef;--bg:#f5f7fb;--card:#fff;--brand:#16213a;--accent:#1e5aa8;
--accent2:#174a8b;--good:#1e7b3a;--goodbg:#e7f6ec;--bad:#b3261e;--badbg:#fdeaea;--warn:#9a6700;--warnbg:#fff4dc}
*{box-sizing:border-box}
html{font-size:16px;scroll-behavior:smooth}
body{margin:0;font-family:system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;color:var(--ink);background:var(--bg);line-height:1.5;min-height:100vh;display:flex;flex-direction:column}
a{color:var(--accent)}
code{word-break:break-all;font-size:.85rem}
.ic{width:1.15em;height:1.15em;flex:none;vertical-align:-.2em}
.top{background:#fff;border-bottom:1px solid var(--line);position:sticky;top:0;z-index:20}
.top .in{max-width:1320px;margin:0 auto;padding:.65rem 1.2rem;display:flex;align-items:center;gap:1rem;flex-wrap:wrap}
.brand{display:flex;align-items:center;gap:.65rem;text-decoration:none;color:var(--ink)}
.logo{width:38px;height:38px;flex:none}
.bname{font-weight:800;letter-spacing:.02em;line-height:1.1}
.bsub{font-size:.66rem;letter-spacing:.12em;color:var(--ink2);text-transform:uppercase}
.nav{display:flex;gap:.1rem;flex-wrap:wrap;flex:1;justify-content:center}
.nav a{color:var(--ink);text-decoration:none;font-size:.88rem;white-space:nowrap;padding:.4rem .55rem;border-radius:8px;display:inline-flex;align-items:center;gap:.35rem;transition:background .15s}
.nav a .ic{color:var(--ink2)}
.nav a:hover{background:#eef3fb}.nav a.on{background:#e4edfa;color:var(--accent);font-weight:600}.nav a.on .ic{color:var(--accent)}
.navbtn{display:none;border:1px solid var(--line);background:#fff;border-radius:8px;padding:.4rem;cursor:pointer;color:var(--ink)}
.side{display:flex;align-items:center;gap:.6rem;flex-wrap:wrap}
.who{font-size:.85rem;color:var(--ink2)}
.tag{background:var(--brand);color:#fff;font-size:.66rem;font-weight:700;letter-spacing:.06em;padding:.2rem .45rem;border-radius:5px;text-transform:uppercase}
.btn{display:inline-flex;align-items:center;gap:.4rem;border:1px solid var(--ink);background:#fff;color:var(--ink);padding:.45rem .9rem;border-radius:9px;
font-size:.88rem;font-weight:600;text-decoration:none;cursor:pointer;font-family:inherit;transition:transform .12s,box-shadow .12s,filter .12s}
.btn.primary{background:var(--brand);border-color:var(--brand);color:#fff}
.btn.blue{background:var(--accent);border-color:var(--accent);color:#fff}
.btn.full{width:100%;justify-content:center;padding:.75rem;font-size:1rem}
.btn:hover{filter:brightness(1.08);transform:translateY(-1px);box-shadow:0 4px 12px rgba(22,33,58,.12)}
.btn:active{transform:none;box-shadow:none}
.btn[disabled]{opacity:.7;cursor:wait;transform:none}
.spin{width:1em;height:1em;border:2px solid currentColor;border-right-color:transparent;border-radius:50%;display:inline-block;animation:sp .7s linear infinite}
@keyframes sp{to{transform:rotate(360deg)}}
form.inline{display:inline;margin:0}
main{max-width:1120px;width:100%;box-sizing:border-box;margin:0 auto;padding:1.6rem 1.2rem 3rem;flex:1 0 auto;animation:fade .2s ease-out}
@keyframes fade{from{opacity:0;transform:translateY(6px)}to{opacity:1;transform:none}}
.hero{display:grid;grid-template-columns:minmax(0,1.3fr) minmax(0,1fr);gap:2rem;align-items:center;padding:1.4rem 0 1.8rem}.hero.solo{grid-template-columns:1fr;text-align:center;max-width:760px;margin:0 auto;padding:5rem 0}.hero.solo .actions{justify-content:center}
.hero h1{font-size:2.4rem;line-height:1.12;margin:.3rem 0 .8rem}
.hero p{color:var(--ink2);font-size:1.08rem;margin:0 0 1.3rem}
.hero .actions{display:flex;gap:.7rem;flex-wrap:wrap}
.trustcard{background:linear-gradient(160deg,#16213a,#1e3a6e);color:#e6ecf7;border-radius:16px;padding:1.4rem 1.5rem;box-shadow:0 12px 32px rgba(22,33,58,.22)}
.trustcard h3{margin:.1rem 0 .8rem;font-size:1.05rem;color:#fff;display:flex;align-items:center;gap:.5rem}
.trustcard .ti{display:flex;gap:.6rem;align-items:flex-start;margin:.55rem 0;font-size:.92rem}
.trustcard .ti .ic{color:#7fb0f0;margin-top:.15rem}
.trustcard code{color:#cfe0fb;font-size:.74rem}
.copy{border:1px solid rgba(255,255,255,.3);background:transparent;color:#cfe0fb;border-radius:7px;padding:.2rem .5rem;font-size:.75rem;cursor:pointer;display:inline-flex;gap:.3rem;align-items:center;margin-top:.4rem;font-family:inherit}
.copy:hover{background:rgba(255,255,255,.1)}
.grid3{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:1rem;margin:1rem 0 1.6rem}
.grid2{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:1rem}
.card{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:1.2rem 1.3rem}
a.card,.card.lift{transition:transform .15s,box-shadow .15s,border-color .15s}
a.card{display:block;text-decoration:none;color:inherit}
a.card:hover,.card.lift:hover{transform:translateY(-3px);box-shadow:0 10px 28px rgba(22,33,58,.10);border-color:#c9d7ee}
.card h2,.card h3{margin:.1rem 0 .5rem}
.card h2{font-size:1.15rem;display:flex;align-items:center;gap:.5rem}
.card h3{font-size:1rem}
.card p{color:var(--ink2);margin:.3rem 0 .8rem;font-size:.94rem}
.badge{width:44px;height:44px;border-radius:12px;display:grid;place-items:center;background:#e4edfa;color:var(--accent);margin-bottom:.7rem}
.badge .ic{width:24px;height:24px}
.badge.g{background:var(--goodbg);color:var(--good)}.badge.w{background:var(--warnbg);color:var(--warn)}
.more{display:inline-flex;align-items:center;gap:.3rem;color:var(--accent);font-weight:600;font-size:.9rem}
a.card:hover .more .ic{transform:translateX(3px)}.more .ic{transition:transform .15s}
.flow{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:.8rem;margin:0 0 1.6rem;counter-reset:st}
.flow .st{background:#fff;border:1px solid var(--line);border-radius:14px;padding:1rem;position:relative}
.flow .st b{display:block;margin:.4rem 0 .2rem}.flow .st span{color:var(--ink2);font-size:.86rem}
.flow .st .ic{width:26px;height:26px;color:var(--accent)}
.flow .st:not(:last-child):after{content:"";position:absolute;right:-.55rem;top:50%;width:.3rem;height:.3rem;border-top:2px solid #9bb3d6;border-right:2px solid #9bb3d6;transform:translateY(-50%) rotate(45deg)}
.sect{font-size:1.25rem;margin:.4rem 0 .9rem}
.kicker{font-size:.72rem;letter-spacing:.12em;text-transform:uppercase;color:var(--accent);font-weight:700}
.authwrap{display:flex;justify-content:center;padding:1rem 0 2rem}
.auth{width:100%;max-width:470px;background:var(--card);border:1px solid var(--line);border-radius:16px;padding:1.8rem 2rem 1.5rem;box-shadow:0 10px 36px rgba(22,33,58,.08)}
.auth .logo{display:block;margin:0 auto .8rem;width:46px;height:46px}
.auth h1{text-align:center;font-size:1.5rem;margin:.2rem 0 .3rem}
.auth .sub{text-align:center;color:var(--ink2);font-size:.9rem;margin:0 0 1.3rem}
.auth .foot{text-align:center;font-size:.88rem;color:var(--ink2);margin:1rem 0 0}
.row2{display:grid;grid-template-columns:1fr 1fr;gap:.9rem}
.field{margin:0 0 .95rem;position:relative}
.field label{display:block;font-weight:600;font-size:.86rem;margin:0 0 .3rem}
.req{color:var(--bad)}
.field input[type=text],.field input[type=email],.field input[type=password],.field input[type=tel],.field input[type=file],.field select{
width:100%;padding:.62rem .75rem;border:1px solid #cfd6e3;border-radius:9px;font-size:.95rem;font-family:inherit;background:#fbfcfe;transition:border-color .15s,box-shadow .15s}
.field input:focus,.field select:focus{outline:none;border-color:var(--accent);background:#fff;box-shadow:0 0 0 3px rgba(30,90,168,.15)}
.pwwrap{position:relative}.pwwrap input{padding-right:2.6rem !important}
.pwtoggle{position:absolute;right:.45rem;top:50%;transform:translateY(-50%);border:0;background:none;color:var(--ink2);cursor:pointer;padding:.25rem;border-radius:6px}
.pwtoggle:hover{background:#eef3fb}
.meter{height:5px;border-radius:5px;background:#e7ebf2;margin-top:.35rem;overflow:hidden}.meter i{display:block;height:100%;width:0;transition:width .2s,background .2s}
.hint{font-size:.78rem;color:var(--ink2);margin-top:.25rem}
.check{display:flex;gap:.5rem;align-items:flex-start;font-size:.85rem;color:var(--ink2);margin:.2rem 0 1rem}
.msg{border-radius:9px;padding:.6rem .85rem;font-size:.9rem;margin:0 0 1rem;border:1px solid;display:flex;gap:.5rem;align-items:flex-start}
.msg .ic{margin-top:.15rem}
.msg.err{background:var(--badbg);border-color:#efb9b5;color:#7c1b15}
.msg.ok{background:var(--goodbg);border-color:#a9dcb8;color:#14532a}
.msg.info{background:#eef3fb;border-color:#d3e0f3;color:#23406e}
.dash{display:grid;grid-template-columns:minmax(0,2fr) minmax(0,1fr);gap:1rem;align-items:start}
.dhead{display:flex;justify-content:space-between;align-items:flex-end;gap:1rem;flex-wrap:wrap;margin-bottom:1rem}
.dhead h1{margin:0;font-size:1.6rem}
.dhead p{margin:.2rem 0 0;color:var(--ink2)}
table.t{width:100%;border-collapse:collapse;font-size:.92rem}
table.t th{text-align:left;font-size:.75rem;letter-spacing:.06em;text-transform:uppercase;color:var(--ink2);border-bottom:1px solid var(--line);padding:.5rem .5rem}
table.t td{border-bottom:1px solid var(--line);padding:.6rem .5rem;vertical-align:middle}
table.t tr:hover td{background:#f8fafd}
table.t td.act{white-space:nowrap;text-align:right}
table.kv{border-collapse:collapse;font-size:.9rem;width:100%}
table.kv th{text-align:left;color:var(--ink2);font-weight:600;padding:.3rem .8rem .3rem 0;vertical-align:top;width:42%}
table.kv td{padding:.3rem 0;vertical-align:top}
.pill{display:inline-flex;align-items:center;gap:.25rem;font-size:.75rem;font-weight:700;padding:.12rem .5rem;border-radius:20px}
.pill.good{background:var(--goodbg);color:var(--good)}
.pill.warn{background:var(--warnbg);color:var(--warn)}
.empty{color:var(--ink2);font-size:.94rem;padding:.8rem 0}
.box{border-radius:12px;padding:1rem 1.2rem;margin:1rem 0;border:2px solid;animation:pop .35s ease-out}
@keyframes pop{from{opacity:0;transform:scale(.97)}to{opacity:1;transform:none}}
.box .vh{display:flex;align-items:center;gap:.6rem}.box .vh .ic{width:30px;height:30px}
.GREEN{background:var(--goodbg);border-color:var(--good)}.GREEN .vh{color:var(--good)}
.RED{background:var(--badbg);border-color:var(--bad)}.RED .vh{color:var(--bad)}
.AMBER{background:var(--warnbg);border-color:var(--warn)}.AMBER .vh{color:var(--warn)}.v{font-size:1.4rem;font-weight:800}
.narrow{max-width:700px}
.drop{display:block;border:2px dashed #b9c8e0;border-radius:14px;padding:1.6rem 1rem;text-align:center;background:#f8fbff;cursor:pointer;transition:border-color .15s,background .15s;margin:.3rem 0 1rem}
.drop:hover,.drop.over{border-color:var(--accent);background:#eef4fd}
.drop .ic{width:38px;height:38px;color:var(--accent)}
.drop b{display:block;margin:.5rem 0 .15rem}.drop span{color:var(--ink2);font-size:.86rem}
.drop input{display:block;margin:.8rem auto 0;font-size:.85rem}
.drop.js input{position:absolute;width:1px;height:1px;opacity:0}
.drop .fname{display:none;margin-top:.6rem;font-weight:600;color:var(--ink)}.drop.has .fname{display:inline-flex;gap:.35rem;align-items:center}
select,input.sm{padding:.35rem .5rem;border:1px solid #cfd6e3;border-radius:8px;font-family:inherit;font-size:.86rem;background:#fbfcfe;max-width:100%}
input.sm{width:15rem}
.btn.sm{padding:.28rem .65rem;font-size:.8rem}
.btn.link{border:0;background:none;color:var(--bad);padding:0 .2rem;font-size:.8rem;text-decoration:underline}
.btn.link:hover{transform:none;box-shadow:none}
.share{display:flex;gap:.4rem;align-items:center;flex-wrap:wrap;margin:.35rem 0 0}
.muted{color:var(--ink2);font-size:.84rem}
.chips{display:flex;gap:.35rem;flex-wrap:wrap;align-items:center}
.chip{display:inline-flex;align-items:center;gap:.2rem;background:#eef3fb;border:1px solid #d3e0f3;border-radius:20px;padding:.1rem .5rem;font-size:.8rem}
.pill.grey{background:#eceff4;color:#4a5672}.pill.bad{background:var(--badbg);color:var(--bad)}
.steps{padding-left:1.2rem;color:var(--ink2)}.btag{display:inline-flex;align-items:center;gap:.2rem;font-size:.72rem;font-weight:700;background:#e4edfa;color:var(--accent);border-radius:99px;padding:.05rem .45rem;margin-right:.35rem}.btag .ic{width:12px;height:12px}.mybranch{font-weight:700;color:var(--ink)}.branchform{display:grid;gap:.5rem}.bstats{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:1rem;margin:0 0 1.2rem}.bstats div{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:.9rem 1.1rem}.bstats b{display:block;font-size:1.5rem;color:var(--brand)}.bstats span{color:var(--ink2);font-size:.88rem}.bwrap{display:grid;grid-template-columns:minmax(0,1fr) minmax(0,1.15fr);gap:1rem;margin-bottom:1.2rem;align-items:start}.mapcard{position:sticky;top:96px}.bmap{width:100%;height:auto;display:block;background:#eef3fb;border-radius:12px}.bmap .river{fill:none;stroke:#bcd3ef;stroke-width:9;stroke-linecap:round}.bmap .lk{stroke:var(--accent);stroke-width:2;stroke-dasharray:5 5;animation:dash 1.2s linear infinite}.bmap .lk.warn{stroke:var(--warn)}.bmap .lk.plan{stroke:#9aa6bd;animation:none}@keyframes dash{to{stroke-dashoffset:-20}}.bmap .pin circle{fill:var(--accent);stroke:#fff;stroke-width:3;transition:r .15s}.bmap .pin.warn circle{fill:var(--warn)}.bmap .pin.plan circle{fill:#9aa6bd}.bmap .pin:hover circle{r:14}.bmap .pin text,.bmap .ho text{font-size:11px;font-weight:700;fill:var(--ink)}.bmap .ho rect{fill:var(--brand)}.bmap .cap{font-size:9px;fill:var(--ink2)}.blist{display:grid;gap:1rem}.bcard{scroll-margin-top:110px;border-left:4px solid var(--accent)}.bcard.warn{border-left-color:var(--warn)}.bcard.plan{border-left-color:#9aa6bd}.bcard:target{box-shadow:0 0 0 3px #b9d0f0,0 10px 28px rgba(22,33,58,.12)}.bh{display:flex;gap:.9rem;align-items:flex-start}.bh .badge{margin:0;flex:none}.bh h3{margin:.1rem 0 .15rem}.place{display:flex;align-items:center;gap:.3rem;color:var(--ink2);font-size:.88rem}.place .ic{width:14px;height:14px}.bstate{margin-left:auto;display:inline-flex;align-items:center;gap:.3rem;font-size:.78rem;font-weight:700;padding:.25rem .6rem;border-radius:99px;background:var(--goodbg);color:var(--good);white-space:nowrap}.bstate.warn{background:var(--warnbg);color:var(--warn)}.bstate.plan{background:#eef1f6;color:var(--ink2)}.bstate .ic{width:14px;height:14px}.facts{list-style:none;padding:0;margin:.2rem 0 0;display:grid;gap:.3rem;font-size:.9rem;color:var(--ink2)}.facts li{display:flex;gap:.45rem;align-items:center}.facts .ic{width:15px;height:15px;color:var(--good);flex:none}.bflow{list-style:none;counter-reset:s;padding:0;margin:0;display:grid;gap:.75rem}.bflow li{counter-increment:s;display:grid;grid-template-columns:30px 1fr;column-gap:.7rem}.bflow li::before{content:counter(s);grid-row:span 2;width:28px;height:28px;border-radius:50%;background:#e4edfa;color:var(--accent);display:grid;place-items:center;font-weight:700;font-size:.85rem}.bflow b{font-size:.95rem}.bflow span{color:var(--ink2);font-size:.9rem}.card h3 .ic{width:17px;height:17px;vertical-align:-3px;margin-right:.3rem;color:var(--warn)}@media (max-width:900px){.bwrap{grid-template-columns:1fr}.mapcard{position:static}.bstats{grid-template-columns:repeat(2,1fr)}}
.filter{display:flex;align-items:center;gap:.4rem;border:1px solid #cfd6e3;border-radius:9px;padding:.35rem .6rem;background:#fff;max-width:320px;margin:0 0 .8rem;color:var(--ink2)}
.filter input{border:0;outline:none;font-family:inherit;font-size:.9rem;width:100%;background:none}
.toast{position:fixed;bottom:1.2rem;left:50%;transform:translateX(-50%);background:var(--brand);color:#fff;padding:.55rem 1rem;border-radius:10px;font-size:.88rem;box-shadow:0 8px 24px rgba(0,0,0,.2);z-index:50;animation:fade .25s}
footer{border-top:1px solid var(--line);background:#fff;color:var(--ink2);font-size:.8rem}
footer .in{max-width:1120px;margin:0 auto;padding:1rem 1.2rem;display:flex;justify-content:space-between;gap:1rem;flex-wrap:wrap;align-items:center}
footer .fl{display:inline-flex;align-items:center;gap:.35rem}
.secbar{background:#0f1f3d;color:#cfd8ea;font-size:.76rem}
.secbar .in{max-width:1180px;margin:0 auto;padding:.35rem 1.2rem;display:flex;gap:1.1rem;flex-wrap:wrap;align-items:center}
.secbar b{color:#fff;letter-spacing:.06em;display:inline-flex;align-items:center;gap:.35rem}.sbi{display:inline-flex;align-items:center;gap:.35rem}
.sd{width:8px;height:8px;border-radius:50%;background:#9aa4b5;display:inline-block}.sd.ok{background:#0aac23;box-shadow:0 0 0 0 rgba(10,172,35,.6);animation:pulse 2.4s infinite}.sd.warn{background:#fbb315}.sd.bad{background:#dc3c3d}
@keyframes pulse{0%{box-shadow:0 0 0 0 rgba(10,172,35,.55)}70%{box-shadow:0 0 0 6px rgba(10,172,35,0)}100%{box-shadow:0 0 0 0 rgba(10,172,35,0)}}
.console{display:grid;grid-template-columns:230px minmax(0,1fr);gap:1.2rem;align-items:start}
.cside{background:#fff;border:1px solid var(--line);border-radius:14px;padding:1rem;position:sticky;top:5rem}
.cside .av{width:44px;height:44px;border-radius:12px;background:linear-gradient(135deg,#16213a,#1e5aa8);color:#fff;display:grid;place-items:center;font-weight:800;font-size:1.2rem}
.cside .nm{font-weight:700;margin:.5rem 0 .2rem}.cside .enc{font-size:.72rem;color:var(--good);margin:.5rem 0 .7rem;display:flex;align-items:center;gap:.3rem}
.cside nav{display:flex;flex-direction:column;gap:.15rem;border-top:1px solid var(--line);padding-top:.6rem}
.cside nav a{color:var(--ink);text-decoration:none;padding:.5rem .6rem;border-radius:8px;font-size:.9rem;display:flex;align-items:center;gap:.5rem;transition:background .15s}
.cside nav a .ic{color:var(--ink2)}
.cside nav a:hover{background:#eef3fb}.cside nav a.on{background:var(--brand);color:#fff;font-weight:600}.cside nav a.on .ic{color:#fff}
.report{display:grid;grid-template-columns:250px minmax(0,1fr);gap:1.2rem;align-items:start}
.rside{background:#fff;border:1px solid var(--line);border-radius:14px;padding:.9rem;position:sticky;top:5rem;max-height:85vh;overflow:auto;font-size:.84rem}
.rs{margin:.55rem 0}.rsn{font-weight:700;color:var(--ink)}.rsn span{color:var(--accent);font-variant-numeric:tabular-nums;margin-right:.2rem}
.rs a{display:block;color:var(--ink2);text-decoration:none;padding:.18rem 0 .18rem .9rem;border-left:2px solid var(--line)}
.rs a:hover{color:var(--accent)}.rs a.on{color:var(--accent);border-left-color:var(--accent);font-weight:600}
article.doc{padding:1.4rem 1.6rem;overflow-x:auto}article.doc h1{font-size:1.45rem;margin-top:0}article.doc h2{font-size:1.15rem;margin-top:1.6rem;border-bottom:1px solid var(--line);padding-bottom:.3rem}
article.doc h3{font-size:1rem}article.doc table{border-collapse:collapse;font-size:.84rem;margin:.6rem 0 1rem;display:block;overflow-x:auto}
article.doc th,article.doc td{border:1px solid var(--line);padding:.35rem .55rem;text-align:left;vertical-align:top}article.doc th{background:#f6f8fb}
article.doc pre{background:#0f1f3d;color:#e2e8f0;padding:.8rem;border-radius:8px;overflow:auto;font-size:.78rem}
article.doc code{background:#f1f4f9;padding:.05rem .25rem;border-radius:4px}article.doc pre code{background:none;padding:0}
article.doc blockquote{border-left:3px solid var(--accent);margin:.8rem 0;padding:.2rem .9rem;color:var(--ink2);background:#f6f8fb}
a.nolink{color:inherit;text-decoration:none;pointer-events:none}
.grid3.tight{margin:.4rem 0}.grid3.tight h3{font-size:.95rem;margin:.2rem 0;display:flex;align-items:center;gap:.4rem}.grid3.tight h3 .ic{color:var(--accent)}.grid3.tight p{font-size:.88rem;color:var(--ink2)}
svg.diagram{width:100%;height:auto;display:block}
@media (max-width:980px){.console,.report{grid-template-columns:minmax(0,1fr)}.cside,.rside{position:static;max-height:none}.flow{grid-template-columns:repeat(2,minmax(0,1fr))}.flow .st:after{display:none}}
@media (max-width:820px){.hero,.dash,.grid3,.grid2{grid-template-columns:minmax(0,1fr)}.hero h1{font-size:1.8rem}.row2{grid-template-columns:1fr;gap:0}.auth{padding:1.4rem 1.1rem}
.top .in{gap:.7rem}.navbtn{display:inline-flex}.nav{order:3;flex-basis:100%;flex-direction:column;display:none}.nav.open{display:flex}.side{margin-left:auto}.top{position:static}}
"""

JS = r"""
(function () {
  "use strict";
  var $ = function (s, r) { return (r || document).querySelector(s); };
  var $$ = function (s, r) { return Array.prototype.slice.call((r || document).querySelectorAll(s)); };
  function toast(t) { var d = document.createElement("div"); d.className = "toast"; d.textContent = t;
    document.body.appendChild(d); setTimeout(function () { d.remove(); }, 1800); }

  // mobile menu
  var nb = $(".navbtn"), nav = $(".nav");
  if (nb && nav) nb.addEventListener("click", function () {
    var o = nav.classList.toggle("open"); nb.setAttribute("aria-expanded", o ? "true" : "false"); });

  // show / hide password + strength meter on the registration form
  $$('input[type=password]').forEach(function (inp) {
    var w = document.createElement("div"); w.className = "pwwrap"; inp.parentNode.insertBefore(w, inp); w.appendChild(inp);
    var b = document.createElement("button"); b.type = "button"; b.className = "pwtoggle"; b.title = "Show password";
    b.setAttribute("aria-label", "Show password"); b.innerHTML = '<svg class="ic" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M2 12s3.6-7 10-7 10 7 10 7-3.6 7-10 7S2 12 2 12z"/><circle cx="12" cy="12" r="3"/></svg>';
    w.appendChild(b);
    b.addEventListener("click", function () { var s = inp.type === "password"; inp.type = s ? "text" : "password"; inp.classList.toggle("pwshown", s);
      b.title = s ? "Hide password" : "Show password"; b.classList.toggle("on", s); inp.focus(); });
  });
  var pw = $('form[action="/register"] input[name=password]');
  if (pw) {
    var m = document.createElement("div"); m.className = "meter"; m.innerHTML = "<i></i>";
    pw.closest(".field").appendChild(m); var bar = m.firstChild;
    pw.addEventListener("input", function () { var v = pw.value, s = 0;
      if (v.length >= 10) s++; if (v.length >= 16) s++; if (/[a-z]/.test(v) && /[A-Z0-9]/.test(v)) s++;
      if (/\s|[^A-Za-z0-9]/.test(v)) s++; if (new Set(v).size < 5) s = 0;
      bar.style.width = (v ? Math.max(12, s * 25) : 0) + "%";
      bar.style.background = ["#dc3c3d", "#dc3c3d", "#fbb315", "#5bab3a", "#1e7b3a"][s]; });
  }

  // drag-and-drop PDF picker on the report check page
  $$(".drop").forEach(function (z) {
    var inp = $("input[type=file]", z), fn = $(".fname", z); z.classList.add("js");
    function show() { if (inp.files && inp.files[0]) { z.classList.add("has"); fn.lastChild.textContent = " " + inp.files[0].name; } }
    inp.addEventListener("change", show);
    ["dragenter", "dragover"].forEach(function (e) { z.addEventListener(e, function (ev) { ev.preventDefault(); z.classList.add("over"); }); });
    ["dragleave", "drop"].forEach(function (e) { z.addEventListener(e, function (ev) { ev.preventDefault(); z.classList.remove("over"); }); });
    z.addEventListener("drop", function (ev) { if (ev.dataTransfer.files.length) { inp.files = ev.dataTransfer.files; show(); } });
  });

  // busy state on submit (one click, visible progress)
  $$("form").forEach(function (f) { f.addEventListener("submit", function (ev) {
    if (f.dataset.confirm && !window.confirm(f.dataset.confirm)) { ev.preventDefault(); return; }
    // a password left visible with the eye button is sent as type=text; switch it back so the
    // browser's password manager still recognises the form and offers to save the account
    $$("input.pwshown", f).forEach(function (i) { i.type = "password"; i.classList.remove("pwshown"); });
    var b = $("button[type=submit]", f); if (!b || f.classList.contains("inline")) return;
    b.dataset.label = b.innerHTML; setTimeout(function () { b.disabled = true; b.innerHTML = '<span class="spin"></span> ' + (b.dataset.busy || "Please wait…"); }, 0);
  }); });

  // coming back with the browser's Back button: re-enable buttons frozen by the busy state
  window.addEventListener("pageshow", function (e) { if (e.persisted) $$("button[disabled]").forEach(function (b) {
    b.disabled = false; if (b.dataset.label) b.innerHTML = b.dataset.label; }); });

  // copy buttons
  $$("[data-copy]").forEach(function (b) { b.addEventListener("click", function () {
    var t = b.getAttribute("data-copy");
    (navigator.clipboard ? navigator.clipboard.writeText(t) : Promise.reject()).then(
      function () { toast("Copied"); }, function () { toast("Select the text and press Ctrl+C"); }); }); });

  // live filter for long tables
  $$("table.t, .soc table").forEach(function (t) {
    var rows = $$("tr", t).filter(function (r) { return !$("th", r); }); if (rows.length < 8) return;
    var w = document.createElement("label"); w.className = "filter";
    w.innerHTML = '<svg class="ic" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"><circle cx="11" cy="11" r="6.5"/><path d="m20 20-4.3-4.3"/></svg><input type="search" placeholder="Filter ' + rows.length + ' rows…" aria-label="Filter table">';
    t.parentNode.insertBefore(w, t);
    $("input", w).addEventListener("input", function (e) { var q = e.target.value.toLowerCase();
      rows.forEach(function (r) { r.style.display = r.textContent.toLowerCase().indexOf(q) < 0 ? "none" : ""; }); });
  });
})();
"""

NAV = [("/", "Home", "home", "home"), ("/about", "About", "about", "info"),
       ("/verify", "Verify", "verify", "check-file"), ("/branches", "Branches", "branches", "map"),
       ("/trust", "Certificates", "trust", "award"),
       ("/evidence", "Evidence", "evidence", "clipboard")]

MENUS = {  # signed-in console menus (role -> [(path, label, icon)])
    "patient": [("/patient", "My reports", "file"), ("/verify", "Check a PDF report", "check-file"),
                ("/trust", "Certificates & trust", "award")],
    "doctor": [("/doctor", "Shared reports", "stethoscope"), ("/verify", "Check a PDF report", "check-file")],
    "lab_staff": [("/staff", "Release desk", "flask"), ("/verify", "Check a PDF report", "check-file")],
    "branch_staff": [("/branch", "Branch portal", "building")],
    "security_admin": [("/admin", "Security overview", "dashboard"), ("/admin/pki", "PKI & CA", "key"),
                       ("/admin/comms", "Secure communication", "lock"),
                       ("/admin/signatures", "Digital signatures", "signature"),
                       ("/admin/monitoring", "Security monitoring", "activity"),
                       ("/admin/portal", "Accounts & audit log", "users"),
                       ("/verify", "Check a PDF report", "check-file"), ("/evidence", "Tests & evidence", "clipboard")],
}


def console(user, path: str, body: str) -> str:
    rname = ROLES[user["role"]][0]
    links = "".join(f'<a href="{h}"{" class=on" if h == path else ""}>{icon(i)}{esc(t)}</a>'
                    for h, t, i in MENUS[user["role"]])
    return (f'<div class="console"><aside class="cside"><div class="av">{esc(user["full_name"][:1].upper())}</div>'
            f'<div class="nm">{esc(user["full_name"])}</div><span class="tag">{esc(rname)}</span>'
            f'<div class="enc">{icon("lock")} Encrypted session (TLS 1.3)</div><nav>{links}</nav></aside><div>{body}</div></div>')


def logout_form(csrf: str) -> str:
    return (f'<form class="inline" method="post" action="/logout"><input type="hidden" name="csrf" value="{esc(csrf)}">'
            f'<button class="btn" type="submit">{icon("logout")}Sign out</button></form>')


def page(title: str, body: str, *, user=None, csrf: str = "", active: str = "", branch_pc: bool = False,
         status: list | None = None, soc_css: bool = False) -> str:
    links = "".join(f'<a href="{h}"{" class=on" if k == active else ""}>{icon(i)}{t}</a>' for h, t, k, i in NAV)
    if branch_pc:  # upload.dhrubotara.test: only the branch sign-in and branch page are routed here (mTLS vhost)
        links = f'<a href="/branch" class=on>{icon("building")}Branch portal</a>'
        side = (f'<span class="who">{esc(user["full_name"])}</span><span class="tag">Branch staff</span>{logout_form(csrf)}'
                if user is not None else '<span class="tag">Branch PC</span>')
    elif user is not None:
        rname, rhome = ROLES[user["role"]]
        side = (f'<a class="btn primary" href="{rhome}">{icon("dashboard")}My dashboard</a>'
                f'<span class="who">{esc(user["full_name"])}</span><span class="tag">{esc(rname)}</span>' + logout_form(csrf))
    else:
        side = (f'<a class="btn" href="/login">{icon("login")}Sign in</a>'
                f'<a class="btn primary" href="/register">{icon("user-plus")}Create account</a>')
    bar = ""
    if status:
        bar = (f'<div class="secbar"><div class="in"><b>{icon("shield")}SECURITY STATUS</b>'
               + "".join(f'<span class="sbi"><span class="sd {esc(s)}" aria-hidden="true"></span>{esc(k)}: {esc(v)}</span>'
                         for k, v, s in status) + "</div></div>")
    soc_link = '<link rel="stylesheet" href="/static/soc.css">' if soc_css else ""
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<title>{esc(title)} · Health &amp; Hope Diagnostic Center</title>
<meta name="viewport" content="width=device-width, initial-scale=1">
<link rel="icon" href="/static/favicon.svg" type="image/svg+xml">
<link rel="stylesheet" href="/static/portal.css">{soc_link}<script src="/static/portal.js" defer></script></head><body>
{bar}<header class="top"><div class="in">
<a class="brand" href="{"/branch" if branch_pc else "/"}">{LOGO}<span><span class="bname">HEALTH &amp; HOPE DIAGNOSTIC CENTER</span><br>
<span class="bsub">PKI-secured laboratory · Dhaka</span></span></a>
<button class="navbtn" type="button" aria-label="Menu" aria-expanded="false">{icon("menu")}</button>
<nav class="nav">{links}</nav><div class="side">{side}</div></div></header>
<main>{body}</main>
<footer><div class="in"><span>© Health &amp; Hope Diagnostic Center · Dhaka</span>
<span class="fl">{icon("lock")}TLS 1.3 · certificates from our own certificate authority</span></div></footer>
</body></html>"""


def field(name: str, label: str, kind: str = "text", *, value: str = "", required: bool = True, placeholder: str = "",
          hint: str = "", autocomplete: str = "", maxlength: int = 128) -> str:
    req = ' <span class="req">*</span>' if required else ""
    attrs = f' required' if required else ""
    if autocomplete:
        attrs += f' autocomplete="{autocomplete}"'
    val = f' value="{esc(value)}"' if value and kind != "password" else ""
    h = f'<div class="hint">{hint}</div>' if hint else ""
    return (f'<div class="field"><label for="{name}">{label}{req}</label>'
            f'<input id="{name}" name="{name}" type="{kind}" placeholder="{esc(placeholder)}" maxlength="{maxlength}"'
            f'{val}{attrs}>{h}</div>')


def messages(errors: list[str] | None = None, ok: str = "", info: str = "") -> str:
    out = "".join(f'<div class="msg err">{icon("alert")}<span>{esc(e)}</span></div>' for e in (errors or []))
    if ok:
        out += f'<div class="msg ok">{icon("check-circle")}<span>{esc(ok)}</span></div>'
    if info:
        out += f'<div class="msg info">{icon("info")}<span>{esc(info)}</span></div>'
    return out
