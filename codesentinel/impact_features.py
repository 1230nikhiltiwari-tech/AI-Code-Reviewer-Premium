"""High-impact repository security and delivery features for CodeSentinel.
All checks are static heuristics; they do not execute untrusted repository code.
"""
from __future__ import annotations
import json, os, re
from pathlib import Path

IGNORE_DIRS={'.git','venv','.venv','__pycache__','node_modules','target','build','dist','.idea'}
TEXT_LIMIT=1_000_000

SECRET_PATTERNS=[
    ('AWS access key', re.compile(r'\bAKIA[0-9A-Z]{16}\b'), 'CRITICAL'),
    ('GitHub token', re.compile(r'\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b'), 'CRITICAL'),
    ('OpenAI API key', re.compile(r'\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b'), 'CRITICAL'),
    ('Private key material', re.compile(r'-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----'), 'CRITICAL'),
    ('Generic credential assignment', re.compile(r'''(?i)\b(api[_-]?key|access[_-]?token|client[_-]?secret|password|passwd|secret)\b\s*[:=]\s*['"]?([^\s'";,]{8,})'''), 'HIGH'),
]
PLACEHOLDERS={'changeme','change_me','your_api_key','your-secret','example','placeholder','password123','xxxxxxxx','<secret>'}

def iter_files(repo_path):
    root=Path(repo_path)
    for current,dirs,files in os.walk(root):
        dirs[:]=[d for d in dirs if d not in IGNORE_DIRS]
        for name in files:
            path=Path(current)/name
            try:
                if path.stat().st_size<=TEXT_LIMIT: yield path
            except OSError: pass

def scan_secrets(repo_path):
    findings=[]
    for path in iter_files(repo_path):
        try: text=path.read_text(encoding='utf-8',errors='ignore')
        except OSError: continue
        if '\x00' in text[:4096]: continue
        for line_no,line in enumerate(text.splitlines(),1):
            has_specific=any(pattern.search(line) for _,pattern,_ in SECRET_PATTERNS[:-1])
            for label,pattern,severity in SECRET_PATTERNS:
                if label=='Generic credential assignment' and has_specific: continue
                for match in pattern.finditer(line):
                    value=match.group(0)
                    if label=='Generic credential assignment':
                        value=match.group(2).strip().strip('"\'')
                        if value.lower() in PLACEHOLDERS or value.startswith(('your_','<','${')): continue
                    if len(value)<8: continue
                    findings.append({'file':str(path.relative_to(repo_path)).replace('\\','/'),'line':line_no,
                      'severity':severity,'type':label,'message':f'Possible {label.lower()} detected. The matched value is redacted.',
                      'redacted_value':(value[:3]+'…[REDACTED]') if len(value)>3 else '[REDACTED]'})
                    if len(findings)>=250: return {'findings':findings,'count':len(findings),'truncated':True,
                      'note':'Pattern-based detection; verify findings manually. Secret values are never included in the report.'}
    return {'findings':findings,'count':len(findings),'truncated':False,
      'note':'Pattern-based detection can produce false positives and may miss unknown formats. Rotate any confirmed exposed credential.'}

def build_sbom(repo_path):
    components=[]; manifests=[]
    root=Path(repo_path)
    def locate(filename):
        direct=root/filename
        if direct.is_file(): return direct
        for candidate in root.rglob(filename):
            if any(part in IGNORE_DIRS for part in candidate.parts): continue
            if candidate.is_file(): return candidate
        return None
    def add(name,version,kind,source):
        name=(name or '').strip(); version=(version or 'UNKNOWN').strip()
        if name: components.append({'type':'library','name':name,'version':version,'scope':'required','purl':None,'source':source,'ecosystem':kind})
    req=locate('requirements.txt')
    if req:
        source=str(req.relative_to(root)).replace('\\','/'); manifests.append(source)
        for line in req.read_text(encoding='utf-8',errors='ignore').splitlines():
            line=line.strip()
            if not line or line.startswith(('#','-')): continue
            m=re.match(r'^([A-Za-z0-9_.-]+)\s*(?:\[.*?\])?\s*(===|==|~=|>=|<=|!=)?\s*([^;\s]+)?',line)
            if m: add(m.group(1),m.group(3) or 'UNPINNED','pypi',source)
    pkg=locate('package.json')
    if pkg:
        source=str(pkg.relative_to(root)).replace('\\','/'); manifests.append(source)
        try:
            data=json.loads(pkg.read_text(encoding='utf-8'))
            for section in ('dependencies','devDependencies','optionalDependencies'):
                for name,version in (data.get(section) or {}).items(): add(name,version,'npm',source)
        except Exception: pass
    pyproject=locate('pyproject.toml')
    if pyproject:
        source=str(pyproject.relative_to(root)).replace('\\','/'); manifests.append(source)
        for line in pyproject.read_text(encoding='utf-8',errors='ignore').splitlines():
            m=re.match(r'''\s*['\"]?([A-Za-z0-9_.-]+)['\"]?\s*=\s*['\"]([^'\"]+)['\"]''',line)
            if m and any(x in line for x in ('>=','==','~=','<')): add(m.group(1),m.group(2),'pypi',source)
    pom=locate('pom.xml')
    if pom:
        source=str(pom.relative_to(root)).replace('\\','/'); manifests.append(source); xml=pom.read_text(encoding='utf-8',errors='ignore')
        for block in re.findall(r'<dependency>(.*?)</dependency>',xml,re.S):
            group=re.search(r'<groupId>(.*?)</groupId>',block,re.S); art=re.search(r'<artifactId>(.*?)</artifactId>',block,re.S); ver=re.search(r'<version>(.*?)</version>',block,re.S)
            if art: add((group.group(1)+':'+art.group(1)) if group else art.group(1),ver.group(1) if ver else 'UNPINNED','maven',source)
    seen=set(); unique=[]
    for c in components:
        key=(c['ecosystem'],c['name'].lower(),c['version'])
        if key not in seen: seen.add(key); unique.append(c)
    for c in unique:
        if c['ecosystem']=='pypi': c['purl']=f"pkg:pypi/{c['name']}@{c['version']}"
        elif c['ecosystem']=='npm': c['purl']=f"pkg:npm/{c['name']}@{c['version']}"
        elif c['ecosystem']=='maven': c['purl']=f"pkg:maven/{c['name'].replace(':','/')}@{c['version']}"
    return {'format':'CycloneDX-compatible inventory','specVersion':'1.5','manifests':manifests,'component_count':len(unique),
      'components':unique,'note':'Inventory is limited to supported manifest parsers. It does not resolve transitive dependencies or validate CVEs.'}

def map_api_surface(repo_path):
    results=[]
    py_patterns=[
      re.compile(r'@(?:\w+\.)?(get|post|put|patch|delete|options|head)\s*\(\s*[\'\"]([^\'\"]+)[\'\"]',re.I),
      re.compile(r'@(?:\w+\.)?route\s*\(\s*[\'\"]([^\'\"]+)[\'\"]([^)]*)\)',re.I),
    ]
    java=re.compile(r'@(Get|Post|Put|Patch|Delete|Request)Mapping\s*\(([^)]*)\)',re.I)
    for path in iter_files(repo_path):
        ext=path.suffix.lower()
        if ext not in {'.py','.java'}: continue
        try: lines=path.read_text(encoding='utf-8',errors='ignore').splitlines()
        except OSError: continue
        for i,line in enumerate(lines):
            method=None; route=None
            if ext=='.py':
                m=py_patterns[0].search(line)
                if m: method=m.group(1).upper(); route=m.group(2)
                else:
                    m=py_patterns[1].search(line)
                    if m:
                        route=m.group(1); mm=re.search(r'methods\s*=\s*\[([^]]+)\]',m.group(2),re.I)
                        method=','.join(re.findall(r'[A-Z]+',mm.group(1))) if mm else 'GET/POST (default/unspecified)'
            else:
                m=java.search(line)
                if m:
                    method=m.group(1).replace('Request','REQUEST').upper()
                    val=re.search(r'["\']([^"\']+)["\']',m.group(2)); route=val.group(1) if val else '(base/unspecified)'
                    meth=re.search(r'RequestMethod\.(\w+)',m.group(2))
                    if meth: method=meth.group(1).upper()
            if not route: continue
            context=' '.join(lines[max(0,i-12):min(len(lines),i+18)]).lower()
            auth=any(k in context for k in ('login_required','current_user','depends(','security(','preauthorize','authenticated','jwt','principal','authorize'))
            results.append({'file':str(path.relative_to(repo_path)).replace('\\','/'),'line':i+1,'method':method,'route':route,
              'auth_signal_detected':auth,'review_flag':'Review authentication/authorization' if not auth else 'Authentication-related signal found'})
            if len(results)>=300: break
    return {'endpoint_count':len(results),'endpoints':results,'note':'Static route discovery for common Python decorators and Java Spring mappings. Authentication status is a context heuristic, not a security proof.'}

def quality_gate(report, min_score=70, max_critical=0, max_high=0):
    summary=report.get('summary') or {}; secrets=report.get('secret_scan') or {}
    # The report summary already includes secret findings in the quality score input.
    critical=int(summary.get('critical',0))
    high=int(summary.get('high',0))
    score=int(report.get('score',0)); checks=[
      {'name':'Minimum quality score','passed':score>=min_score,'actual':score,'required':min_score},
      {'name':'Critical findings limit','passed':critical<=max_critical,'actual':critical,'allowed':max_critical},
      {'name':'High findings limit','passed':high<=max_high,'actual':high,'allowed':max_high},
    ]
    return {'status':'PASS' if all(x['passed'] for x in checks) else 'FAIL','passed':all(x['passed'] for x in checks),
      'policy':{'min_score':min_score,'max_critical':max_critical,'max_high':max_high},'checks':checks,
      'note':'Policy result is based on CodeSentinel static heuristics; it is not a substitute for tests or a full security audit.'}

def to_sarif(report):
    all_findings=[]
    for f in report.get('findings',[]):
        all_findings.append({'ruleId':str(f.get('rule') or 'STATIC'),'level':_level(f.get('severity')),'message':f.get('message') or f.get('title') or 'Finding',
          'file':f.get('file','unknown'),'line':max(1,int(f.get('line') or 1)),'title':f.get('title') or 'Static analysis finding'})
    for f in (report.get('secret_scan') or {}).get('findings',[]):
        all_findings.append({'ruleId':'SECRET-'+re.sub(r'\W+','-',f.get('type','SECRET')).upper(),'level':_level(f.get('severity')),'message':f.get('message','Possible secret detected'),
          'file':f.get('file','unknown'),'line':max(1,int(f.get('line') or 1)),'title':f.get('type','Secret detected')})
    rules={}
    results=[]
    for f in all_findings:
        rules[f['ruleId']]={'id':f['ruleId'],'name':f['title'],'shortDescription':{'text':f['title']}}
        results.append({'ruleId':f['ruleId'],'level':f['level'],'message':{'text':f['message']},'locations':[{'physicalLocation':{'artifactLocation':{'uri':f['file']},'region':{'startLine':f['line']}}}]})
    return {'$schema':'https://json.schemastore.org/sarif-2.1.0.json','version':'2.1.0','runs':[{'tool':{'driver':{'name':'CodeSentinel','informationUri':'https://github.com/','rules':list(rules.values())}},'results':results}]}

def _level(severity):
    return {'CRITICAL':'error','HIGH':'error','MEDIUM':'warning','LOW':'note','ERROR':'error'}.get(str(severity).upper(),'warning')
