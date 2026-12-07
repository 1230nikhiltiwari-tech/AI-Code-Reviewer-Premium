import os
import shutil
import subprocess
import tempfile


def clone_repository(repo_url):
    repo_id = next(tempfile._get_candidate_names())

    clone_path = os.path.join(
        tempfile.gettempdir(),
        "ai_code_reviewer",
        repo_id
    )

    os.makedirs(
        os.path.dirname(clone_path),
        exist_ok=True
    )

    result = subprocess.run(
        [
            "git",
            "clone",
            "--depth",
            "1",
            repo_url,
            clone_path
        ],
        capture_output=True,
        text=True
    )

    if result.returncode != 0:
        raise RuntimeError(
            result.stderr.strip()
        )

    return clone_path


def cleanup_repository(repo_path):
    if os.path.exists(repo_path):
        shutil.rmtree(
            repo_path,
            ignore_errors=True
        )