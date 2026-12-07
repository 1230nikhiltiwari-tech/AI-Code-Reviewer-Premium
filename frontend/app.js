const fileInput = document.getElementById("repoFile");
const analyzeBtn = document.getElementById("analyzeBtn");

const statusText = document.getElementById("status");
const results = document.getElementById("results");

const totalIssues = document.getElementById("totalIssues");
const highIssues = document.getElementById("highIssues");
const mediumIssues = document.getElementById("mediumIssues");
const lowIssues = document.getElementById("lowIssues");

const findingsContainer = document.getElementById("findings");


analyzeBtn.addEventListener("click", async () => {

    const file = fileInput.files[0];

    if (!file) {
        statusText.textContent = "Please select a ZIP file.";
        return;
    }

    if (!file.name.endsWith(".zip")) {
        statusText.textContent = "Only ZIP files are allowed.";
        return;
    }

    const formData = new FormData();

    formData.append("file", file);

    statusText.textContent = "Analyzing repository...";

    analyzeBtn.disabled = true;

    try {

        const response = await fetch(
            "http://127.0.0.1:8000/review",
            {
                method: "POST",
                body: formData
            }
        );

        const data = await response.json();

        if (!response.ok) {
            throw new Error(data.detail || "Analysis failed");
        }

        displayResults(data);

        statusText.textContent = "Analysis completed successfully.";

    } catch (error) {

        console.error(error);

        statusText.textContent =
            "Error: " + error.message;

    } finally {

        analyzeBtn.disabled = false;

    }

});


function displayResults(data) {

    results.classList.remove("hidden");

    const summary = data.summary;

    totalIssues.textContent = summary.total_issues;
    highIssues.textContent = summary.high;
    mediumIssues.textContent = summary.medium;
    lowIssues.textContent = summary.low;

    findingsContainer.innerHTML = "";

    data.findings.forEach((finding) => {

        const card = document.createElement("div");

        card.className = "finding";

        card.innerHTML = `
            <span class="severity ${finding.severity}">
                ${finding.severity}
            </span>

            <h3>${finding.title}</h3>

            <p>
                <strong>File:</strong>
                ${finding.file}
            </p>

            <p>
                <strong>Line:</strong>
                ${finding.line}
            </p>

            <p>
                ${finding.message}
            </p>

            <code>${escapeHtml(finding.code)}</code>
        `;

        findingsContainer.appendChild(card);

    });

}


function escapeHtml(text) {

    if (!text) return "";

    return text
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;")
        .replace(/'/g, "&#039;");

}