"""Offline repository intelligence checks. These are heuristics, not formal proofs."""
import os, re, hashlib
from collections import defaultdict

SOURCE_EXTENSIONS = {'.py', '.java'}
IGNORED = {'.git', 'venv', '.venv', '__pycache__', 'node_modules', 'target', 'build', 'dist'}

def inspect_dependencies(repo_path):
    manifests=[]; unpinned=[]
    req=os.path.join(repo_path,'requirements.txt')
    if os.path.isfile(req):
        manifests.append('requirements.txt')
        with open(req,encoding='utf-8',errors='ignore') as f:
            for raw in f:
                line=raw.strip()
                if not line or line.startswith(('#','-')): continue
                if not re.search(r'(==|~=|>=|<=|!=)',line): unpinned.append(line)
    for rel in ('pom.xml','package.json','pyproject.toml','Pipfile','build.gradle','build.gradle.kts'):
        if os.path.isfile(os.path.join(repo_path,rel)): manifests.append(rel)
    return {'manifests':manifests,'unpinned':unpinned,'note':'Manifest inspection only; this offline check does not confirm known CVEs or whether packages are outdated.'}

def count_source(repo_path):
    files=0; lines=0
    for root,dirs,names in os.walk(repo_path):
        dirs[:]=[d for d in dirs if d not in IGNORED]
        for name in names:
            if os.path.splitext(name)[1].lower() in SOURCE_EXTENSIONS:
                files+=1
                try:
                    with open(os.path.join(root,name),encoding='utf-8',errors='ignore') as f: lines+=sum(1 for _ in f)
                except OSError: pass
    return files,lines

def _source_files(repo_path):
    for root, dirs, names in os.walk(repo_path):
        dirs[:] = [d for d in dirs if d not in IGNORED]
        for name in names:
            if os.path.splitext(name)[1].lower() in SOURCE_EXTENSIONS:
                path=os.path.join(root,name)
                try:
                    with open(path,encoding='utf-8',errors='ignore') as f: yield path, f.readlines()
                except OSError: continue

def detect_duplicates(repo_path, min_lines=6):
    """Find repeated normalized consecutive line blocks across source files."""
    blocks=defaultdict(list)
    for path, lines in _source_files(repo_path):
        rel=os.path.relpath(path,repo_path)
        normalized=[]
        for line in lines:
            value=re.sub(r'\s+',' ',line.strip())
            normalized.append(value if value and not value.startswith(('#','//','*')) else '')
        for start in range(max(0,len(normalized)-min_lines+1)):
            chunk=normalized[start:start+min_lines]
            if sum(bool(x) for x in chunk)<min_lines: continue
            digest=hashlib.sha1('\n'.join(chunk).encode()).hexdigest()
            blocks[digest].append({'file':rel,'start_line':start+1,'end_line':start+min_lines-1})
    matches=[{'locations':locs,'lines':min_lines} for locs in blocks.values() if len({x['file'] for x in locs})>1]
    matches.sort(key=lambda x:(-len(x['locations']),x['locations'][0]['file']))
    return {'duplicate_blocks':matches[:30],'count':len(matches),'note':f'Exact normalized {min_lines}-line matches; similar-but-not-identical code is not detected.'}

def complexity_hotspots(repo_path):
    hotspots=[]
    patterns=re.compile(r'\b(if|elif|for|while|except|case|catch)\b|&&|\|\|')
    for path, lines in _source_files(repo_path):
        score=sum(len(patterns.findall(line)) for line in lines)
        if score:
            hotspots.append({'file':os.path.relpath(path,repo_path),'complexity_indicator':score,'lines':len(lines)})
    hotspots.sort(key=lambda x:x['complexity_indicator'],reverse=True)
    return {'hotspots':hotspots[:10],'method':'File-level decision-point count (heuristic), not formal cyclomatic complexity.'}

def test_readiness(repo_path):
    test_files=[]; source_files=[]
    for path,_ in _source_files(repo_path):
        rel=os.path.relpath(path,repo_path).replace('\\','/'); low=rel.lower()
        if '/test' in low or low.startswith('test') or low.endswith(('test.py','tests.py','_test.py')) or 'test' in os.path.basename(low): test_files.append(rel)
        else: source_files.append(rel)
    return {'test_files':test_files[:100],'test_file_count':len(test_files),'source_file_count':len(source_files),
            'status':'Tests detected' if test_files else 'No recognizable test files found',
            'note':'File-presence heuristic only. It does not execute tests or measure test coverage.'}

def repository_hygiene(repo_path):
    files=set()
    for root,dirs,names in os.walk(repo_path):
        dirs[:]=[d for d in dirs if d not in IGNORED]
        for name in names: files.add(os.path.relpath(os.path.join(root,name),repo_path).replace('\\','/').lower())
    checks={
      'README documentation':any(os.path.basename(x).startswith('readme') for x in files),
      'License file':any(os.path.basename(x).startswith('license') or os.path.basename(x)=='copying' for x in files),
      'Git ignore rules':'.gitignore' in {os.path.basename(x) for x in files},
      'CI workflow':any(x.startswith('.github/workflows/') for x in files),
      'Security policy':any(os.path.basename(x)=='security.md' for x in files),
      'Contribution guide':any(os.path.basename(x).startswith('contributing') for x in files),
    }
    return {'checks':checks,'passed':sum(checks.values()),'total':len(checks),'missing':[k for k,v in checks.items() if not v],
            'note':'Repository-practice checklist based on file presence; it does not judge document quality.'}
