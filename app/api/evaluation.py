import json
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel
from app.api.apk import _apk_dir
from app.evaluation import evaluate
router=APIRouter(prefix='/api/evaluation')
class Case(BaseModel):
    id: str
    cwe: str
    positive: bool
    location: str
    evidence: str
class Review(BaseModel):
    cases: list[Case]
    reviews: dict[str,dict[str,str]]
@router.get('/{apk_id}/runs')
def runs(apk_id:str):
    return [dict(run_id=p.parent.name,created_at=json.loads(p.read_text(encoding='utf-8')).get('created_at')) for p in sorted(_apk_dir(apk_id).glob('runs/*/scan.json'))]
@router.post('/{apk_id}/{run_id}')
def save(apk_id:str,run_id:str,body:Review):
    if len(run_id)!=32 or any(c not in '0123456789abcdef' for c in run_id): raise HTTPException(400,'Invalid run ID')
    d=_apk_dir(apk_id)/'runs'/run_id
    if not (d/'scan.json').exists(): raise HTTPException(404,'Run not found')
    cases=[c.model_dump() for c in body.cases]
    ids={c['id'] for c in cases}
    if len(ids)!=len(cases) or any(not all(c[k].strip() for k in ('id','cwe','location','evidence')) for c in cases): raise HTTPException(422,'Unique IDs and evidence required')
    if any(k not in ids or v not in ('detected','not_detected','pending') for r in body.reviews.values() for k,v in r.items()): raise HTTPException(422,'Invalid review')
    report=json.loads((d/'scan.json').read_text(encoding='utf-8'))
    result=evaluate(cases,body.reviews,{r['name']:r['status'] for r in report['results']})
    payload={'run_id':run_id,'cases':cases,'reviews':body.reviews,**result}
    (d/'evaluation.json').write_text(json.dumps(payload,ensure_ascii=False,indent=2),encoding='utf-8')
    return payload

@router.get('/{apk_id}/history')
def history(apk_id:str):
    from statistics import mean
    records=[]; grouped={}
    for p in _apk_dir(apk_id).glob('runs/*/scan.json'):
        d=json.loads(p.read_text(encoding='utf-8'))
        for r in d['results']:
            records.append(dict(run_id=p.parent.name,created_at=d.get('created_at'),**r))
            if r['status']=='ok': grouped.setdefault(r['name'],[]).append(r['duration_s'])
    return {'records':sorted(records,key=lambda r:r['created_at'] or ''),'averages':[{'scanner':k,'n':len(v),'mean':mean(v)} for k,v in grouped.items()]}

@router.get('/{apk_id}/{run_id}')
def load(apk_id:str,run_id:str):
    if len(run_id)!=32 or any(c not in '0123456789abcdef' for c in run_id): raise HTTPException(400,'Invalid run ID')
    d=_apk_dir(apk_id)/'runs'/run_id
    if not (d/'scan.json').exists(): raise HTTPException(404,'Run not found')
    report=json.loads((d/'scan.json').read_text(encoding='utf-8'))
    p=d/'evaluation.json'
    return {'report':report,'evaluation':json.loads(p.read_text(encoding='utf-8')) if p.exists() else None}
