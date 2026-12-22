import json, os, subprocess, sys
HERE = os.path.dirname(os.path.abspath(__file__))
shots, tag, out = sys.argv[1], sys.argv[2], sys.argv[3]
W = 1180
L = {"status": (0, 0, 48, 8), "telemetry": (0, 8, 48, 20), "timeline": (0, 28, 30, 15), "counts": (30, 28, 18, 15),
     "threat": (0, 43, 48, 11), "incidents": (0, 54, 48, 15), "rawtable": (0, 69, 48, 14)}
col = (W - 8) / 48.0
parts = []
for n, (x, y, w, h) in L.items():
    src = "file:///" + os.path.join(shots, "%s_%s.png" % (n, tag)).replace("\\", "/")
    parts.append('<img src="%s" style="position:absolute;left:%dpx;top:%dpx">' % (src, int(x * col), y * 28))
H = 83 * 28 + 16
html = '<html><body style="margin:0;background:#1d1e24;width:%dpx;height:%dpx;position:relative">%s</body></html>' % (W + 16, H, "".join(parts))
hp = os.path.join(shots, "compose_%s.html" % tag)
open(hp, "w").write(html)
subprocess.run([r"C:\Program Files\Google\Chrome\Application\chrome.exe", "--headless=new", "--disable-gpu", "--hide-scrollbars",
                "--allow-file-access-from-files", "--force-device-scale-factor=1", "--window-size=%d,%d" % (W + 16, H),
                "--screenshot=" + out, "file:///" + hp.replace("\\", "/")], capture_output=True, timeout=120)
print(out)
