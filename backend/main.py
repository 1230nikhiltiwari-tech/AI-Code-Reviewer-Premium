from pydantic import BaseModel
from analyzer.git_manager import (
    clone_repository,
    cleanup_repository
)
from backend.database import (
    initialize_database,
    save_repository,
    save_findings,
    get_repository_history
)
from fastapi import FastAPI, UploadFile, File
from fastapi.responses import HTMLResponse
import os
import shutil
import zipfile
import tempfile

from analyzer.scanner import scan_repository, generate_summary


app = FastAPI(
    title="AI Code Engineering Agent",
    description="Repository-level code analysis system"
)
initialize_database()


BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
UPLOAD_DIR = os.path.join(BASE_DIR, "uploaded_repositories")

os.makedirs(UPLOAD_DIR, exist_ok=True)


@app.get("/")
def home():
    return {
        "project": "AI Code Engineering Agent",
        "status": "running",
        "version": "1.0"
    }


@app.get("/health")
def health():
    return {
        "status": "healthy"
    }


@app.post("/review")
async def review_repository(file: UploadFile = File(...)):

    if not file.filename.endswith(".zip"):
        return {
            "error": "Please upload a ZIP repository."
        }

    repository_id = next(tempfile._get_candidate_names())

    repository_path = os.path.join(
        UPLOAD_DIR,
        repository_id
    )

    os.makedirs(repository_path, exist_ok=True)

    zip_path = os.path.join(
        repository_path,
        "repository.zip"
    )

    with open(zip_path, "wb") as buffer:
        shutil.copyfileobj(file.file, buffer)

    try:

        with zipfile.ZipFile(zip_path, "r") as zip_ref:
            zip_ref.extractall(repository_path)

        # 1. Scan repository
        findings = scan_repository(repository_path)

        # 2. Generate summary
        summary = generate_summary(findings)

        # 3. Save repository in SQL
        db_repository_id = save_repository(file.filename)

        # 4. Save every finding in SQL
        save_findings(db_repository_id, findings)

        return {
            "repository": file.filename,
            "database_id": db_repository_id,
            "summary": summary,
            "findings": findings
        }

    except zipfile.BadZipFile:

        return {
            "error": "Invalid ZIP file."
        }

    except Exception as e:

        return {
            "error": str(e)
        }


@app.get("/dashboard", response_class=HTMLResponse)
def dashboard():

    return """
    <!DOCTYPE html>

    <html>

    <head>

        <title>AI Code Engineering Agent</title>

        <style>

            body {
                font-family: Arial;
                background: #10131a;
                color: white;
                margin: 40px;
            }

            .container {
                max-width: 900px;
                margin: auto;
            }

            h1 {
                font-size: 34px;
            }

            .card {
                background: #1b202b;
                padding: 25px;
                border-radius: 12px;
                margin-top: 20px;
            }

            button {
                padding: 12px 20px;
                background: #4f8cff;
                border: none;
                color: white;
                border-radius: 8px;
                cursor: pointer;
            }

            pre {
                background: #080a0f;
                padding: 20px;
                overflow-x: auto;
                border-radius: 8px;
            }

        </style>

    </head>

    <body>

        <div class="container">

            <h1>AI Code Engineering Agent</h1>

            <p>
                Repository-level code analysis platform
            </p>

            <div class="card">

                <h2>Upload Repository</h2>

                <input type="file" id="repo">

                <br><br>

                <button onclick="reviewRepo()">
                    Analyze Repository
                </button>

            </div>

            <div class="card">

                <h2>Analysis Result</h2>

                <pre id="result">
Waiting for repository...
                </pre>

            </div>

        </div>


        <script>

            async function reviewRepo() {

                const fileInput =
                    document.getElementById("repo");

                if (!fileInput.files.length) {

                    alert("Please select a ZIP repository.");

                    return;
                }

                const formData = new FormData();

                formData.append(
                    "file",
                    fileInput.files[0]
                );

                document.getElementById("result").textContent =
                    "Analyzing repository...";

                const response = await fetch(
                    "/review",
                    {
                        method: "POST",
                        body: formData
                    }
                );

                const data = await response.json();

                document.getElementById("result").textContent =
                    JSON.stringify(data, null, 2);
            }

        </script>

    </body>

    </html>
    """
class RepositoryRequest(BaseModel):
    repo_url: str


@app.post("/review/github")
def review_github_repository(request: RepositoryRequest):

    repo_path = None

    try:
        repo_path = clone_repository(request.repo_url)

        findings = scan_repository(repo_path)

        summary = generate_summary(findings)

        repository_id = save_repository(request.repo_url)

        save_findings(repository_id, findings)

        return {
            "repository": request.repo_url,
            "database_id": repository_id,
            "summary": summary,
            "findings": findings
        }

    except Exception as e:
        return {
            "error": str(e)
        }

    finally:
        if repo_path:
            cleanup_repository(repo_path)