from collections import Counter

def build_quality_report(findings, file_count, line_count, dependency_data=None):
    counts=Counter(str(f.get('severity','LOW')).upper() for f in findings)
    # Transparent heuristic: issue penalties are capped to keep score in 0..100.
    penalty=counts['CRITICAL']*18 + counts['HIGH']*10 + counts['MEDIUM']*5 + counts['LOW']*2 + counts['ERROR']*8
    score=max(0, min(100, 100-penalty))
    recommendations=[]
    for severity, label, impact in [('CRITICAL','Resolve critical findings first',18),('HIGH','Fix high-severity security and correctness findings',10),('MEDIUM','Address maintainability and exception-handling findings',5),('LOW','Clean up low-severity style and debug findings',2)]:
        n=counts.get(severity,0)
        if n:
            recommendations.append({'title':label,'related_issues':n,'estimated_points':min(impact*n,25),'priority':severity})
    if file_count == 0:
        recommendations.append({'title':'Add supported source files (.py or .java) for analysis','related_issues':0,'estimated_points':0,'priority':'INFO'})
    if dependency_data and dependency_data.get('unpinned'):
        recommendations.append({'title':'Pin dependency versions for reproducible builds','related_issues':len(dependency_data['unpinned']),'estimated_points':2,'priority':'MEDIUM'})
    potential=min(100, score + sum(x['estimated_points'] for x in recommendations))
    # Dimensions are heuristic indicators, not formal industry certifications.
    security_penalty=sum(10 for f in findings if any(k in (f.get('title','')+' '+f.get('message','')).lower() for k in ['credential','eval','security','sql']))
    maintain_penalty=counts['LOW']*2+counts['MEDIUM']*2
    return {
      'score':score, 'potential_score':potential,
      'score_method':'Heuristic estimate based on detected findings and severity; not a formal certification.',
      'dimensions':{'security':max(0,100-security_penalty),'maintainability':max(0,100-maintain_penalty),'reliability':max(0,100-counts['HIGH']*8-counts['MEDIUM']*3),'coverage':min(100, file_count*10)},
      'recommendations':recommendations,
      'summary':{'total_issues':len(findings),'critical':counts['CRITICAL'],'high':counts['HIGH'],'medium':counts['MEDIUM'],'low':counts['LOW'],'error':counts['ERROR'],'files_scanned':file_count,'lines_scanned':line_count}
    }
