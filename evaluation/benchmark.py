"""Warm single-process benchmark of the bundled index with published queries."""
import json
import math
import platform
import sqlite3
import statistics
import sys
import time
from contextlib import closing
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from open_security_agent.__main__ import database
from open_security_agent.catalog import search


def evaluate():
    cases=json.loads((ROOT/"evaluation/queries.json").read_text())
    positive=[c for c in cases if c[1]]
    negative=[c for c in cases if not c[1]]
    durations=[]
    with closing(database()) as db:
        def run(q):
            return [r["id"] for r in search(db,q,3)]
        results={q:run(q) for q,_ in cases}
        for _ in range(20):
            for q,_ in cases:
                start=time.perf_counter_ns()
                run(q)
                durations.append((time.perf_counter_ns()-start)/1e6)
    durations.sort()
    return {"profile":"warm FTS only, one process, top 3, 20 repetitions",
            "python":platform.python_version(),"sqlite":sqlite3.sqlite_version,
            "index_bytes":(ROOT/"assets/catalog.sqlite").stat().st_size,"queries_timed":len(durations),
            "positive":len(positive),"top1":sum(results[q][:1]==[target] for q,target in positive),
            "top3":sum(target in results[q] for q,target in positive),
            "negative":len(negative),"empty_as_expected":sum(not results[q] for q,_ in negative),
            "median_ms":round(statistics.median(durations),3),
            "p95_ms":round(durations[math.ceil(.95*len(durations))-1],3),"results":results}


if __name__=="__main__":
    print(json.dumps(evaluate(),ensure_ascii=False,indent=2))
