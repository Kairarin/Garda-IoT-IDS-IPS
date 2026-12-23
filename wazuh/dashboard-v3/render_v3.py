#!/usr/bin/env python3
"""Uji render v3: data asli dari wazuh-indexer + font asli Wazuh Dashboard
(Inter UI, Roboto Mono), render di Chrome headless, lalu AUDIT OTOMATIS:
  - teks terpotong (melebihi `limit`)
  - teks keluar dari kartu/panel
  - teks saling bertumpuk
Hasil: out3/shots/<panel>_<lebar>.png + out3/shots/audit_<lebar>.json

usage: render_v3.py <from_iso> <to_iso> <lebar_dashboard_css> [hover_iso]
"""
import copy
import json
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "out3")
SHOTS = os.path.join(OUT, "shots")
VEGA = os.path.join(HERE, "..", "render", "node_modules", "vega", "build", "vega.min.js")
FONTS = os.path.abspath(os.path.join(HERE, "..", "fonts")).replace("\\", "/")
CHROME = r"C:\Program Files\Google\Chrome\Application\chrome.exe"
SSH = ["ssh", "-o", "BatchMode=yes", os.environ.get("GARDA_WAZUH_SSH", "zidan@192.168.1.78")]

REMOTE = r'''
import json, subprocess, sys
C = "/etc/wazuh-indexer/certs"
out = []
for q in json.load(sys.stdin):
    r = subprocess.run(["curl", "-s", "-m", "30", "--cert", C + "/admin.pem", "--key", C + "/admin-key.pem",
                        "--cacert", C + "/root-ca.pem", "-H", "Content-Type: application/json",
                        "https://127.0.0.1:9200/" + q["index"] + "/_search", "-d", json.dumps(q["body"])],
                       capture_output=True, text=True)
    out.append(json.loads(r.stdout))
print(json.dumps(out))
'''

FONTFACE = "".join(
    "@font-face{font-family:'%s';src:url('file:///%s/%s');font-weight:%d}" % (fam, FONTS, f, w)
    for fam, f, w in [("Inter UI", "Inter-UI-Regular.woff2", 400), ("Inter UI", "Inter-UI-Medium.woff2", 500),
                      ("Inter UI", "Inter-UI-SemiBold.woff2", 600), ("Inter UI", "Inter-UI-Bold.woff2", 700),
                      ("Roboto Mono", "RobotoMono-Regular.ttf", 400), ("Roboto Mono", "RobotoMono-Medium.ttf", 500),
                      ("Roboto Mono", "RobotoMono-Bold.ttf", 700)])

AUDIT_JS = r"""
function audit(view){
  const W=view.width(), H=view.height();
  const ctx=document.createElement('canvas').getContext('2d');
  const items=[], trunc=[], over=[], overlaps=[];
  function walk(mark, ox, oy, box){
    if(!mark || !mark.items) return;
    for(const it of mark.items){
      if(mark.marktype==='group'){
        const gx=ox+(it.x||0), gy=oy+(it.y||0);
        let b=box;
        const nm=(mark.name||'');
        if(/^(hud|card)/.test(nm) && it.width>0 && it.height>0) b=[gx,gy,gx+it.width,gy+it.height,nm];
        for(const ch of (it.items||[])) walk(ch, gx, gy, b);
      } else if(mark.marktype==='text'){
        if(it.text===undefined||it.text===null) continue;
        const lines=Array.isArray(it.text)?it.text.map(String):[String(it.text)];
        if(lines.join('').trim()==='') continue;
        if(it.opacity===0||it.fillOpacity===0) continue;
        const fs=it.fontSize||11;
        ctx.font=(it.fontStyle||'')+' '+(it.fontWeight||'')+' '+fs+'px '+(it.font||'sans-serif');
        let w=Math.max(...lines.map(l=>ctx.measureText(l).width));
        if(it.limit>0 && w>it.limit+0.5){trunc.push({t:lines.join(' | '),w:Math.round(w),limit:Math.round(it.limit)}); w=it.limit;}
        const lh=it.lineHeight||fs, h=fs*0.95+(lines.length-1)*lh;
        const x=ox+(it.x||0)+(it.dx||0), y=oy+(it.y||0)+(it.dy||0);
        const al=it.align||'left', bl=it.baseline||'alphabetic';
        const x0=al==='center'?x-w/2:(al==='right'?x-w:x);
        const y0=bl==='top'?y:(bl==='middle'?y-h/2:(bl==='bottom'?y-h:y-fs*0.75));
        const bx=[x0,y0,x0+w,y0+h];
        items.push({b:bx,t:lines.join(' | ')});
        if(box && (bx[0]<box[0]-1||bx[2]>box[2]+1||bx[1]<box[1]-1||bx[3]>box[3]+1))
          over.push({t:lines.join(' | '),box:box[4],b:bx.map(Math.round),limit:box.slice(0,4).map(Math.round)});
      }
    }
  }
  walk(view.scenegraph().root,0,0,[0,0,W,H,'view']);
  for(let i=0;i<items.length;i++)for(let j=i+1;j<items.length;j++){
    const a=items[i].b,b=items[j].b;
    const ix=Math.min(a[2],b[2])-Math.max(a[0],b[0]), iy=Math.min(a[3],b[3])-Math.max(a[1],b[1]);
    if(ix>-0.5&&iy>-0.5) overlaps.push({a:items[i].t,b:items[j].t,ix:Math.round(ix),iy:Math.round(iy)});
  }
  return {texts:items.length,truncated:trunc,overflow:over,overlaps:overlaps};
}
"""


def sub_tf(o, rng):
    if isinstance(o, dict):
        if o.get("%timefilter%") is True:
            return {"gte": rng[0], "lte": rng[1], "format": "strict_date_optional_time"}
        if o.get("%timefilter%") in ("min", "max"):
            import datetime as _dt
            iso = rng[0] if o["%timefilter%"] == "min" else rng[1]
            return int(_dt.datetime.fromisoformat(iso.replace("Z", "+00:00")).timestamp() * 1000)
        return {k: sub_tf(v, rng) for k, v in o.items()}
    if isinstance(o, list):
        return [sub_tf(v, rng) for v in o]
    return o


def dig(o, prop):
    for p in prop.split("."):
        o = o[p]
    return o


def _wz(v):
    """Nilai JSON -> bentuk yang disimpan Wazuh di data.* (string; float 6 desimal)."""
    if isinstance(v, dict):
        return {k: _wz(x) for k, x in v.items()}
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, int):
        return str(v)
    if isinstance(v, float):
        return str(int(v)) if v.is_integer() else "%f" % v
    return v


_XAI_FAKE = None


def _xai_fakes():
    """GARDA_INJECT_XAI=<iso> + GARDA_INJECT_SAMPLES=<events.jsonl dari uji sandbox>:
    event tiruan DOS_CONFIRMED (XAI+MITRE), AUTO_BLOCK pelanggaran ke-2, DOS_CONFIRM_HELD
    dan OFFENDER_RESET untuk UJI TAMPILAN SAJA (tidak pernah ditulis ke indeks)."""
    global _XAI_FAKE
    if _XAI_FAKE is not None:
        return _XAI_FAKE
    import datetime as _dt
    iso = os.environ.get("GARDA_INJECT_XAI")
    path = os.environ.get("GARDA_INJECT_SAMPLES")
    if not iso or not path:
        _XAI_FAKE = {}
        return _XAI_FAKE
    t0 = _dt.datetime.fromisoformat(iso.replace("Z", "+00:00"))
    ev = [json.loads(l) for l in open(path, encoding="utf-8") if l.strip()]
    pick = {"DOS_CONFIRM_HELD": (None, 300, 100121, 5, "GARDA-IoT: DoS confirmation held"),
            "DOS_CONFIRMED": (1, 60, 100102, 10, "GARDA-IoT: DoS confirmed"),
            "AUTO_BLOCK": (1, 55, 100126, 12, "GARDA-IoT: Repeat offender re-blocked"),
            "OFFENDER_RESET": (None, 10, 100122, 5, "GARDA-IoT: Offender history reset")}
    out = {}
    for name, (idx, ago, rid, lvl, desc) in pick.items():
        cand = [e for e in ev if e["event_name"] == name]
        if not cand:
            continue
        e = dict(cand[idx if idx is not None and idx < len(cand) else 0])
        ts = (t0 - _dt.timedelta(seconds=ago)).isoformat().replace("+00:00", "Z")
        e["timestamp"] = ts
        out[name] = {"_source": {"timestamp": ts, "rule": {"id": str(rid), "level": lvl, "description": desc},
                                 "data": _wz(e)}}
    _XAI_FAKE = out
    return out


def inject(panel, dname, vals):
    """GARDA_INJECT_HELD=<iso>: tambahkan event DOS_CONFIRM_HELD tiruan (uji tampilan saja)."""
    fx = _xai_fakes()
    if fx and isinstance(vals, list):
        hits = sorted(fx.values(), key=lambda h: h["_source"]["timestamp"], reverse=True)
        if panel == "threat":
            if dname == "xe":
                return [h for h in hits if h["_source"]["data"]["event_name"] in ("DOS_CONFIRMED", "DOS_CONFIRM_HELD")] + vals
            if dname == "tg":
                return [{"key": "DOS_CONFIRMED", "doc_count": 2}, {"key": "AUTO_BLOCK", "doc_count": 2},
                        {"key": "BLOCK_EXTENDED", "doc_count": 6}]
            if dname == "rid":
                return [{"key": "100126", "doc_count": 1}, {"key": "100122", "doc_count": 1}, {"key": "100121", "doc_count": 1}]
            if dname == "ab" and "AUTO_BLOCK" in fx:
                return [fx["AUTO_BLOCK"]]
        if panel in ("incidents", "timeline") and dname in ("all", "ev"):
            return vals + hits
        if panel == "status" and dname == "blk" and "AUTO_BLOCK" in fx:
            return [fx["AUTO_BLOCK"]]
        if panel == "status" and dname == "latest" and vals:
            v = json.loads(json.dumps(vals))
            v[0]["_source"]["data"].update({"block_active": "true", "ips_action": "BLOCKED"})
            return v
    iso = os.environ.get("GARDA_INJECT_HELD")
    if not iso or not isinstance(vals, list):
        return vals
    fake = {"_source": {"timestamp": iso, "rule": {"level": 3, "description": "GARDA-IoT: DOS_CONFIRM_HELD"},
                        "data": {"timestamp": iso, "event_name": "DOS_CONFIRM_HELD", "case_id": "GARDA-20261221-009999",
                                 "attack_counter": "12", "flow_pps": "0.0", "flow_min_pps": "5", "src_ip": "unknown",
                                 "target_ip": "192.168.1.76"}}}
    if dname in ("all", "ev", "events") and panel in ("incidents", "timeline", "telemetry"):
        return vals + [fake]
    if dname == "latest" and vals:
        v = json.loads(json.dumps(vals))
        v[0]["_source"]["data"].update({"final_state": "UNDER MONITORING", "attack_counter": "12"})
        return v
    if dname == "cnt":
        return vals + [{"key": "DOS_CONFIRM_HELD", "doc_count": 1}]
    return vals


def panel_px(w_cols, h_rows, total_w):
    col = (total_w - 8) / 48.0
    return int(w_cols * col - 8 - 16), int(h_rows * 20 + (h_rows - 1) * 8 - 16)


def main():
    rng = (sys.argv[1], sys.argv[2])
    total_w = int(sys.argv[3])
    hover = sys.argv[4] if len(sys.argv) > 4 else None
    os.makedirs(SHOTS, exist_ok=True)
    layout = json.load(open(os.path.join(OUT, "layout.json")))
    specs, queries = {}, []
    for name in layout:
        sp = json.load(open(os.path.join(OUT, "specs", name + ".json"), encoding="utf-8"))
        specs[name] = sp
        for d in sp["data"]:
            if "url" in d:
                queries.append({"index": d["url"]["index"], "body": sub_tf(d["url"]["body"], rng)})
    subprocess.run(SSH + ["cat > /tmp/garda_q.py"], input=REMOTE, text=True, check=True)
    p = subprocess.run(SSH + ["sudo -n python3 /tmp/garda_q.py; rm -f /tmp/garda_q.py"], input=json.dumps(queries),
                       text=True, capture_output=True, encoding="utf-8", check=True)
    results = json.loads(p.stdout)
    vega_js = open(VEGA, encoding="utf-8").read()
    i = 0
    report = {}
    for name, sp in specs.items():
        sp = copy.deepcopy(sp)
        for d in sp["data"]:
            if "url" in d:
                res = results[i]
                i += 1
                vals = [] if "error" in res else dig(res, d["format"]["property"])
                if "error" in res:
                    print("  !! query error", name, d["name"], json.dumps(res["error"])[:200])
                del d["url"], d["format"]
                d["values"] = inject(name, d["name"], vals)
        w, h = panel_px(*layout[name], total_w)
        hover_js = ("view.signal('hover', Date.parse('%s')); await view.runAsync();" % hover) if (hover and name == "telemetry") else ""
        html = """<!doctype html><html><head><meta charset="utf-8"><style>%s
html,body{margin:0;background:#1d1e24} #v{width:%dpx;height:%dpx;padding:8px}</style>
<script>%s</script><script>%s</script></head><body><div id="v"></div><pre id="audit"></pre><script>
(async()=>{
 try{
  await Promise.all(['400 12px "Inter UI"','500 12px "Inter UI"','600 12px "Inter UI"','700 12px "Inter UI"',
     '400 12px "Roboto Mono"','500 12px "Roboto Mono"'].map(f=>document.fonts.load(f)));
  const spec=%s;
  const view=new vega.View(vega.parse(spec),{renderer:'canvas',container:'#v',hover:true});
  view.width(%d).height(%d);
  await view.runAsync(); %s
  document.getElementById('audit').textContent='AUDIT'+JSON.stringify(audit(view))+'ENDAUDIT';
 }catch(e){document.getElementById('audit').textContent='AUDIT'+JSON.stringify({error:String(e)})+'ENDAUDIT';}
})();
</script></body></html>""" % (FONTFACE, w, h, vega_js, AUDIT_JS, json.dumps(sp), w - 20, h - 18, hover_js)
        tag = "%s_%d%s" % (name, total_w, "_hover" if hover_js else "")
        hp = os.path.join(SHOTS, tag + ".html")
        open(hp, "w", encoding="utf-8").write(html)
        url = "file:///" + hp.replace("\\", "/")
        common = [CHROME, "--headless=new", "--disable-gpu", "--hide-scrollbars", "--allow-file-access-from-files",
                  "--force-device-scale-factor=1", "--virtual-time-budget=6000"]
        dom = subprocess.run(common + ["--dump-dom", url], capture_output=True, text=True, encoding="utf-8", timeout=120).stdout
        m = re.search(r"AUDIT(.*?)ENDAUDIT", dom, re.S)
        a = json.loads(m.group(1).replace("&amp;", "&").replace("&lt;", "<").replace("&gt;", ">")) if m else {"error": "no audit"}
        report[name] = a
        subprocess.run(common + ["--window-size=%d,%d" % (w + 16, h + 16), "--screenshot=" + os.path.join(SHOTS, tag + ".png"), url],
                       capture_output=True, timeout=120)
        if "error" in a:
            print("%-10s ERROR %s" % (name, a["error"]))
        else:
            print("%-10s %4dx%-4d teks=%-4d terpotong=%-3d keluar=%-3d tumpuk=%-3d" % (
                name, w, h, a["texts"], len(a["truncated"]), len(a["overflow"]), len(a["overlaps"])))
    json.dump(report, open(os.path.join(SHOTS, "audit_%d.json" % total_w), "w", encoding="utf-8"), indent=1, ensure_ascii=False)


if __name__ == "__main__":
    main()
