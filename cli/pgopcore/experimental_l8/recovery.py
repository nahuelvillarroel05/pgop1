"""Rank current, explicitly eligible source bytes. Neighborhoods are hints, never verdicts."""
import re
import time
from collections import defaultdict, deque
from .lexical import analyze
from .evidence import canonical,hash_bytes,module

WORD=re.compile(r"[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*",re.ASCII)
STOP=set("a an and as at by class code condition declaration does exact file for from has if in into is it method module of on one or returns should snapshot source specified that the this to uses when with within".split())

def terms(task):
    text=task.get("text","")
    names=set(WORD.findall(text))
    for probe in [task.get("predicate",{}), *task.get("declared_subclaims",[])]:
        claim=probe.get("claim",{})
        names.update(v for k,v in claim.items() if k in ("qualified","scope","name","alias") and isinstance(v,str))
    return names,{w.lower() for name in names for w in name.split(".") if len(w)>1 and w.lower() not in STOP}

def ranked_lines(task,path,raw,cache):
    ident=(path,hash_bytes(raw))
    if ident not in cache:
        cache[ident]=analyze(raw,module(path))
    index,_=cache[ident]
    lines=raw.decode("utf-8").splitlines()
    names,words=terms(task)
    lowers={n.lower() for n in names}
    scores=defaultdict(int)
    anchors=set()
    for i,line in enumerate(lines,1):
        tokens={w.lower() for name in WORD.findall(line) for w in name.split(".")}
        score=len(tokens&words)*4
        if score: scores[i]=score
    if index:
        for qual,_,node,anc in index.names:
            short=qual.rsplit(".",1)[-1]
            exact=qual.lower() in lowers or any(qual.lower().endswith("."+n) for n in lowers if "." in n)
            named=short.lower() in words
            if not (exact or named):continue
            n=node.lineno;anchors.update([*anc,n])
            scores[n]+=11 if exact else 7
            for j in range(n+1,min(node.end_lineno,len(lines))+1):
                line=lines[j-1].lstrip()
                if line.startswith(("if ","elif ","except","raise ","return ","await ","for ","else:")) or ("(" in line and not line.startswith(("#",'"',"'"))):
                    scores[j]+=12 if exact else 7
                if scores.get(j):scores[j]+=4
        for scope,mod,level,name,alias,node in index.imports:
            if any(isinstance(s,str) and s.lower() in lowers for s in (scope,mod,name,alias)):
                scores[node.lineno]+=10
    if not scores and lines:
        scores[1]=1
    # Prefer body hits. Expand only locally. Keep enclosing lexical context in the first window.
    chosen=set(); order=[]
    def add(i):
        if 1<=i<=len(lines) and i not in chosen:
            chosen.add(i);order.append(i)
    ranked=sorted(scores,key=lambda i:(-scores[i],i))
    for i in sorted(anchors,key=lambda i:(-scores[i],i))[:3]:add(i)
    for i in ranked[:4]:add(i)
    boundary=len(order)
    for i in ranked[:10]:
        for j in (i-1,i+1,i-2,i+2):add(j)
    return order,boundary

def retrieve(tasks,files,limits,cache):
    began=time.perf_counter_ns();cpu=time.process_time_ns()
    max_files,max_lines,max_bytes=(limits[k] for k in ("files","lines","bytes"))
    if min(max_files,max_lines,max_bytes)<=0:
        return {"sources":[],"line_count":0,"utf8_bytes":0,"status":"BUDGET_EXHAUSTED"}
    names=list(files); requested=[]; by_path=defaultdict(list)
    for t in tasks:
        paths=t.get("paths",[])
        if not paths:
            names_qualified,_=terms(t)
            paths=[p for p in names if any(n==module(p) or n.startswith(module(p)+".") for n in names_qualified)]
        for p in dict.fromkeys(paths):
            if p in names:
                by_path[p].append(t)
                if p not in requested:requested.append(p)
    selected=requested[:max_files]
    if not selected and tasks:
        selected=names[:min(max_files,2)]
    queues={};initial={}; banks={};evicted=0
    for p in selected:
        raw=files[p]; banks[p]=raw.decode("utf8").splitlines()
        views=[ranked_lines(t,p,raw,cache) for t in by_path[p] or tasks]
        order=list(dict.fromkeys(i for k in range(max((len(v) for v,_ in views),default=0)) for v,_ in views for i in v[k:k+1]))
        queues[p]=deque(order);initial[p]=set(i for v,n in views for i in v[:n])
    output=defaultdict(list); n=0;expansions=set()
    def render():
        return [{"path":p,"lines":sorted(rows),"reasons":["public path and lexical/syntactic context"]}
                for p,rows in output.items() if rows]
    while n<max_lines and any(queues.values()):
        for p,q in queues.items():
            if not q or n>=max_lines: continue
            i=q.popleft()
            if len(banks[p])>1 and len(output[p])+1>=len(banks[p]):
                q.clear();continue
            output[p].append([i,banks[p][i-1]])
            if len(canonical(render()))>max_bytes:
                output[p].pop();evicted+=1;continue
            n+=1
            if i not in initial[p]:expansions.add(p)
    sources=render()
    return {"sources":sources,"line_count":n,"utf8_bytes":len(canonical(sources)) if sources else 0,
            "source_reads":len(selected),"eligible_files":len(names),"files_not_opened":len(names)-len(selected),
            "expanded_paths":sorted(expansions),"over_byte_budget_candidates":evicted,
            "elapsed_ns":time.perf_counter_ns()-began,"cpu_ns":time.process_time_ns()-cpu}
