"""Run CodeSentinel's offline quality gate in CI without executing repository code."""
import argparse, json, sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from analyzer.scanner import scan_repository
from codesentinel.impact_features import scan_secrets, quality_gate
from codesentinel.quality import build_quality_report
from codesentinel.extra_analysis import count_source, inspect_dependencies

p=argparse.ArgumentParser()
p.add_argument('path',nargs='?',default='.')
p.add_argument('--min-score',type=int,default=70)
p.add_argument('--max-critical',type=int,default=0)
p.add_argument('--max-high',type=int,default=0)
a=p.parse_args()
findings=scan_repository(a.path)
secrets=scan_secrets(a.path)
combined=findings+[{'severity':x['severity'],'title':x['type'],'message':x['message']} for x in secrets['findings']]
files,lines=count_source(a.path)
report=build_quality_report(combined,files,lines,inspect_dependencies(a.path))
report['secret_scan']=secrets
result=quality_gate(report,a.min_score,a.max_critical,a.max_high)
print(json.dumps({'quality_score':report['score'],'findings':len(findings),'secret_findings':secrets['count'],'quality_gate':result},indent=2))
sys.exit(0 if result['passed'] else 1)
