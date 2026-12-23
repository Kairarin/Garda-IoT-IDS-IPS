#!/usr/bin/env python3
"""Pasang saved objects GARDA (ndjson dari stdin) langsung ke indeks .kibana
memakai sertifikat admin wazuh-indexer. Backup + rollback dibuat lebih dulu."""
import datetime, json, os, ssl, sys, urllib.request

C = "/etc/wazuh-indexer/certs"
BASE = "https://127.0.0.1:9200"
ctx = ssl.create_default_context(cafile=C + "/root-ca.pem")
ctx.load_cert_chain(C + "/admin.pem", C + "/admin-key.pem")
# CA demo Wazuh tidak punya ekstensi keyUsage; Python 3.13+ menolaknya dalam mode strict.
ctx.verify_flags &= ~ssl.VERIFY_X509_STRICT


def req(method, path, body=None):
    data = json.dumps(body).encode() if body is not None else None
    r = urllib.request.Request(BASE + path, data=data, method=method, headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(r, context=ctx, timeout=30) as resp:
            return json.loads(resp.read())
    except urllib.error.HTTPError as e:
        return {"_http_error": e.code, "body": e.read().decode()[:500]}


objs = [json.loads(l) for l in sys.stdin if l.strip()]
ids = ["%s:%s" % (o["type"], o["id"]) for o in objs]
cfg = [h["_id"] for h in req("GET", "/.kibana/_search?q=type:config&size=10")["hits"]["hits"]]
ts = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
bdir = "/var/backups/garda-dashboard-" + ts
os.makedirs(bdir, mode=0o700)
before = req("POST", "/.kibana/_mget", {"ids": ids + cfg})
json.dump(before, open(bdir + "/before.json", "w"), indent=1)
open(bdir + "/rollback.py", "w").write('''import json, ssl, urllib.request
C = "/etc/wazuh-indexer/certs"
ctx = ssl.create_default_context(cafile=C + "/root-ca.pem"); ctx.load_cert_chain(C + "/admin.pem", C + "/admin-key.pem")
ctx.verify_flags &= ~ssl.VERIFY_X509_STRICT
def req(m, p, b=None):
    r = urllib.request.Request("https://127.0.0.1:9200" + p, data=json.dumps(b).encode() if b is not None else None, method=m, headers={"Content-Type": "application/json"})
    try:
        return urllib.request.urlopen(r, context=ctx, timeout=30).read().decode()[:200]
    except urllib.error.HTTPError as e:
        return "HTTP %%d" %% e.code
for d in json.load(open("%s/before.json"))["docs"]:
    if d.get("found"):
        print("restore", d["_id"], req("PUT", "/.kibana/_doc/" + d["_id"] + "?refresh=true", d["_source"]))
    else:
        print("delete ", d["_id"], req("DELETE", "/.kibana/_doc/" + d["_id"] + "?refresh=true"))
''' % bdir)
open(bdir + "/rollback.sh", "w").write("#!/bin/sh\n# Kembalikan dashboard GARDA + setting tema seperti sebelum %s\nsudo python3 %s/rollback.py\n" % (ts, bdir))
os.chmod(bdir + "/rollback.sh", 0o755)
print("backup:", bdir, "(%d dokumen)" % len(before["docs"]))

now = datetime.datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
for o in objs:
    doc = {"type": o["type"], o["type"]: o["attributes"], "references": o["references"],
           "migrationVersion": o["migrationVersion"], "updated_at": now}
    r = req("PUT", "/.kibana/_doc/%s:%s?refresh=true" % (o["type"], o["id"]), doc)
    print("%-45s %s" % (o["type"] + ":" + o["id"], r.get("result", r)))

if "--dark" in sys.argv:
    for cid in cfg:
        d = req("GET", "/.kibana/_doc/" + cid)
        src = d["_source"]
        src["config"]["theme:darkMode"] = True
        src["updated_at"] = now
        r = req("PUT", "/.kibana/_doc/" + cid + "?refresh=true", src)
        print("%-45s %s (theme:darkMode=true)" % (cid, r.get("result", r)))
