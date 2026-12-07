import sqlite3
import os

DB_PATH = os.path.join(
    os.path.dirname(__file__),
    "code_reviewer.db"
)


def get_connection():
    connection = sqlite3.connect(DB_PATH)
    connection.row_factory = sqlite3.Row
    return connection


def initialize_database():
    connection = get_connection()
    cursor = connection.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS repositories (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            uploaded_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS findings (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            repository_id INTEGER NOT NULL,
            file TEXT NOT NULL,
            line INTEGER,
            severity TEXT,
            rule TEXT,
            title TEXT,
            message TEXT,
            code TEXT,
            FOREIGN KEY (repository_id)
                REFERENCES repositories(id)
        )
    """)

    connection.commit()
    connection.close()


def save_repository(name):
    connection = get_connection()
    cursor = connection.cursor()

    cursor.execute(
        "INSERT INTO repositories (name) VALUES (?)",
        (name,)
    )

    repository_id = cursor.lastrowid

    connection.commit()
    connection.close()

    return repository_id


def save_findings(repository_id, findings):
    connection = get_connection()
    cursor = connection.cursor()

    for finding in findings:

        cursor.execute("""
            INSERT INTO findings (
                repository_id,
                file,
                line,
                severity,
                rule,
                title,
                message,
                code
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            repository_id,
            finding.get("file"),
            finding.get("line"),
            finding.get("severity"),
            finding.get("rule"),
            finding.get("title"),
            finding.get("message"),
            finding.get("code")
        ))

    connection.commit()
    connection.close()


def get_repository_history():
    connection = get_connection()
    cursor = connection.cursor()

    cursor.execute("""
        SELECT
            r.id,
            r.name,
            r.uploaded_at,
            COUNT(f.id) AS issue_count
        FROM repositories r
        LEFT JOIN findings f
            ON r.id = f.repository_id
        GROUP BY r.id
        ORDER BY r.id DESC
    """)

    results = [dict(row) for row in cursor.fetchall()]

    connection.close()

    return results