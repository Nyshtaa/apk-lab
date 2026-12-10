from pathlib import Path
from . import androguard_scan, mobsf, semgrep, trueseeing
from .base import ScanResult, Timer

def scan_all(apk: Path, out_dir: Path) -> dict:
    out_dir.mkdir(parents=True, exist_ok=True)
    results, findings = [], []
    def ag():
        fs = androguard_scan.get_findings(apk)
        return ScanResult('androguard','ok',findings_count=len(fs)), fs
    def sg():
        r = semgrep.run(apk,out_dir)
        return r, semgrep.get_findings(r.raw_path) if r.status == 'ok' else []
    for name, fn in [('androguard',ag),('semgrep',sg),('mobsf',lambda:mobsf.run(apk,out_dir)),('trueseeing',lambda:trueseeing.run(apk,out_dir))]:
        with Timer() as t:
            try: r, fs = fn()
            except Exception as e: r, fs = ScanResult(name,'error',error=str(e)), []
        r.duration_s = t.elapsed
        if r.status == 'ok': findings.extend(fs)
        results.append(r)
    return {'results':results,'findings':findings}
