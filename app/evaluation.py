"""Metrics on explicitly reviewed control cases, never on scanner union."""
from itertools import combinations

def ratio(a,b): return a/b if b else None

def evaluate(cases, reviews, statuses):
    rows=[]; sets={}
    for scanner,status in statuses.items():
        if status != 'ok':
            rows.append({'scanner':scanner,'status':status}); continue
        counts=dict(TP=0,FP=0,FN=0,TN=0); pending=0; detected=set(); categories=set(); covered=set()
        for c in cases:
            positive=c['positive']; category=c['cwe']; value=reviews.get(scanner,{}).get(c['id'])
            if positive: categories.add(category)
            if value not in ('detected','not_detected'):
                pending+=1; continue
            hit=value=='detected'
            counts['TP' if positive and hit else 'FN' if positive else 'FP' if hit else 'TN']+=1
            if hit: detected.add(c['id'])
            if hit and positive: covered.add(category)
        tp,fp,fn=counts['TP'],counts['FP'],counts['FN']
        complete=bool(cases) and pending==0
        rows.append(dict(scanner=scanner,status=status,**counts,pending=pending,precision=ratio(tp,tp+fp) if complete else None,recall=ratio(tp,tp+fn) if complete else None,f1=ratio(2*tp,2*tp+fp+fn) if complete else None,coverage=ratio(len(covered),len(categories)) if complete else None))
        if complete: sets[scanner]=detected
    pairs=[{'a':a,'b':b,'jaccard':ratio(len(sets[a]&sets[b]),len(sets[a]|sets[b]))} for a,b in combinations(sets,2)]
    return {'metrics':rows,'pairs':pairs,'scope':'Reviewed control cases only'}
