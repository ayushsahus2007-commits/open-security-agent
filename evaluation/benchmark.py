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
from open_security_agent.catalog import retrieve, search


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
        context_cases = json.loads((ROOT / "evaluation/retrieval-cases.json").read_text())
        context_results = []
        cited_durations = []
        for query, domain, expected, expected_mode in context_cases:
            strict = search(db, query, 1, domain)
            cited = retrieve(db, query, 1, domain)
            context_results.append({
                "query": query, "domain": domain, "expected": expected, "expected_mode": expected_mode,
                "strict": strict[0]["id"] if strict else None,
                "retrieved": cited["notes"][0]["id"] if cited["notes"] else None, "mode": cited["mode"],
            })
        for iteration in range(21):
            for query, domain, _, _ in context_cases:
                start = time.perf_counter_ns()
                retrieve(db, query, 3, domain)
                if iteration:
                    cited_durations.append((time.perf_counter_ns() - start) / 1e6)
    cited_durations.sort()
    durations.sort()
    context_positives = [case for case in context_results if case["expected"] is not None]
    context_negatives = [case for case in context_results if case["expected"] is None]
    return {"profile":"warm FTS only, one process, top 3, 20 repetitions",
            "python":platform.python_version(),"sqlite":sqlite3.sqlite_version,
            "index_bytes":(ROOT/"assets/catalog.sqlite").stat().st_size,"queries_timed":len(durations),
            "positive":len(positive),"top1":sum(results[q][:1]==[target] for q,target in positive),
            "top3":sum(target in results[q] for q,target in positive),
            "negative":len(negative),"empty_as_expected":sum(not results[q] for q,_ in negative),
            "median_ms":round(statistics.median(durations),3),
            "p95_ms":round(durations[math.ceil(.95*len(durations))-1],3),"results":results,
            "cited_retrieval": {
                "profile": "Warm cited retrieval, limit 3, includes article reads and SHA-256 verification",
                "queries_timed": len(cited_durations),
                "median_ms": round(statistics.median(cited_durations), 3),
                "p95_ms": round(cited_durations[math.ceil(.95 * len(cited_durations)) - 1], 3),
                "positive": len(context_positives),
                "strict_top1": sum(row["strict"] == row["expected"] for row in context_positives),
                "cited_top1": sum(row["retrieved"] == row["expected"] for row in context_positives),
                "negative": len(context_negatives),
                "abstained": sum(row["retrieved"] is None for row in context_negatives),
                "cases": context_results,
            }}


if __name__=="__main__":
    print(json.dumps(evaluate(),ensure_ascii=False,indent=2))
