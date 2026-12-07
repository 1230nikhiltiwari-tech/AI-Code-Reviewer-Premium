RULES = [
    {
        "id": "PY001",
        "language": "python",
        "pattern": "eval(",
        "severity": "HIGH",
        "title": "Dangerous eval() usage",
        "message": "eval() can execute arbitrary code. Avoid it with untrusted input."
    },
    {
        "id": "PY002",
        "language": "python",
        "pattern": "except:",
        "severity": "MEDIUM",
        "title": "Bare except",
        "message": "Bare except catches every exception and can hide real bugs."
    },
    {
        "id": "PY003",
        "language": "python",
        "pattern": "password =",
        "severity": "HIGH",
        "title": "Possible hardcoded credential",
        "message": "Credentials should not be stored directly in source code."
    },
    {
        "id": "JAVA001",
        "language": "java",
        "pattern": "System.out.println",
        "severity": "LOW",
        "title": "Debug output",
        "message": "Consider using a proper logging framework for production code."
    },
    {
        "id": "JAVA002",
        "language": "java",
        "pattern": "catch (Exception",
        "severity": "MEDIUM",
        "title": "Broad exception handling",
        "message": "Catching Exception broadly can hide specific failures."
    },
    {
        "id": "JAVA003",
        "language": "java",
        "pattern": "password =",
        "severity": "HIGH",
        "title": "Possible hardcoded credential",
        "message": "Credentials should not be hardcoded in source code."
    }
]