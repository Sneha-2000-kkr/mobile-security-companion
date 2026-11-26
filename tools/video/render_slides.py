"""Render each scene to a 1920x1080 PNG with Playwright."""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from scenes import SCENES
from playwright.sync_api import sync_playwright

OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "out")
os.makedirs(OUT, exist_ok=True)

CSS = """
*{box-sizing:border-box;margin:0;padding:0}
body{width:1920px;height:1080px;background:radial-gradient(1200px 700px at 85% -10%,#12324a 0%,#0b1420 55%,#070d15 100%);
 color:#e6edf3;font-family:'Segoe UI',Inter,Arial,sans-serif;padding:90px 120px;position:relative;overflow:hidden}
.tag{position:absolute;top:40px;left:120px;font-size:22px;letter-spacing:3px;text-transform:uppercase;color:#3ddbb4;font-weight:600}
.foot{position:absolute;bottom:36px;left:120px;right:120px;display:flex;justify-content:space-between;font-size:20px;color:#6b7d90}
.bar{position:absolute;bottom:0;left:0;height:6px;background:linear-gradient(90deg,#3ddbb4,#4aa3ff)}
h1.big{font-size:92px;line-height:1.05;font-weight:700;margin:20px 0}
h2{font-size:56px;font-weight:700;margin:30px 0 40px}
h2.warn{color:#ffb454}
.path{font-size:26px;font-weight:400;color:#7f93a8;font-family:Consolas,monospace;vertical-align:middle}
.sub{font-size:34px;color:#9fb3c8;margin-top:10px}
.center{display:flex;flex-direction:column;align-items:center;justify-content:center;text-align:center;height:100%}
.logo{font-size:130px}
.chips{margin-top:50px;display:flex;gap:20px}
.chips span{border:2px solid #3ddbb4;color:#3ddbb4;border-radius:40px;padding:12px 32px;font-size:28px}
.big-list{list-style:none;font-size:38px;line-height:1.45}
.big-list.small{font-size:33px}
.big-list li{padding:14px 0 14px 50px;position:relative}
.big-list li:before{content:'';position:absolute;left:0;top:34px;width:20px;height:20px;border-radius:50%;background:#3ddbb4}
.big-list.left{text-align:left;margin-top:10px}
h2.warn + .big-list li:before{background:#ffb454}
b{color:#fff}
code{font-family:Consolas,monospace;background:#162636;color:#7ee0c3;padding:2px 10px;border-radius:8px;font-size:.88em}
.steps{font-size:35px;line-height:1.45;padding-left:60px}
.steps li{padding:12px 0}
.arch{display:flex;gap:40px;align-items:stretch;margin-top:20px}
.box{flex:1;background:#101e2c;border:2px solid #24384c;border-radius:24px;padding:40px}
.box.accent{border-color:#3ddbb4;box-shadow:0 0 60px rgba(61,219,180,.15)}
.bt{font-size:40px;font-weight:700;margin-bottom:18px}
.bd{font-size:28px;color:#9fb3c8;line-height:1.5}
.arrow{font-size:70px;color:#3ddbb4;align-self:center}
.arch2{display:flex;gap:30px;margin-top:50px}
.pill{flex:1;background:#0f2a2a;border:1px solid #2a6b5c;color:#9ff0d8;border-radius:16px;padding:22px 30px;font-size:27px}
.split{display:flex;gap:80px;align-items:center;height:100%}
.split>div{flex:1}
.phone{height:860px;border-radius:36px;border:3px solid #24384c;box-shadow:0 30px 80px rgba(0,0,0,.6)}
table.score{border-collapse:collapse;font-size:30px;width:100%}
table.score th{text-align:left;color:#7f93a8;font-weight:600;padding:12px;border-bottom:2px solid #24384c}
table.score td{padding:14px 12px;border-bottom:1px solid #1a2b3c}
table.score td:last-child{color:#ffb454;font-weight:700;text-align:right}
.note{font-size:28px;color:#9fb3c8;margin-top:30px}
pre.code{background:#0a1520;border:2px solid #1f3346;border-radius:20px;padding:36px 44px;font-family:Consolas,'Cascadia Code',monospace;
 font-size:27px;line-height:1.55;color:#cfe3f5;white-space:pre;overflow:hidden}
.kanon{margin-top:40px;font-family:Consolas,monospace;font-size:44px;letter-spacing:2px}
.kanon .sent{background:#3ddbb4;color:#062018;padding:8px 16px;border-radius:10px 0 0 10px;font-weight:700}
.kanon .kept{background:#1d2f40;color:#7f93a8;padding:8px 16px;border-radius:0 10px 10px 0}
.grid{display:grid;grid-template-columns:1fr 1fr;gap:20px;margin-top:36px}
.grid div{background:#101e2c;border-left:6px solid #3ddbb4;border-radius:12px;padding:20px 26px;font-size:27px}
.stats{display:flex;gap:30px;margin-top:70px}
.stats div{flex:1;background:#101e2c;border-radius:20px;padding:34px;font-size:28px;color:#9fb3c8;text-align:center}
.stats span{display:block;font-size:76px;font-weight:800;color:#3ddbb4;margin-bottom:6px}
"""

def page_html(i, s):
    pct = (i + 1) / len(SCENES) * 100
    return f"""<!doctype html><html><head><meta charset="utf-8"><style>{CSS}</style></head><body>
<div class="tag">{s['tag']}</div>{s['html']}
<div class="foot"><span>Aegis Mobile Security Companion</span><span>{i+1} / {len(SCENES)}</span></div>
<div class="bar" style="width:{pct}%"></div></body></html>"""

with sync_playwright() as p:
    try:
        b = p.chromium.launch(channel="chrome")
    except Exception:
        b = p.chromium.launch(channel="msedge")
    pg = b.new_page(viewport={"width": 1920, "height": 1080})
    for i, s in enumerate(SCENES):
        path = os.path.join(OUT, f"slide_{i:02d}.html")
        with open(path, "w", encoding="utf-8") as f:
            f.write(page_html(i, s))
        pg.goto("file:///" + path.replace("\\", "/"))
        pg.wait_for_timeout(300)
        pg.screenshot(path=os.path.join(OUT, f"slide_{i:02d}.png"))
        print("rendered", i)
    b.close()
