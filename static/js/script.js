// =========================================================
// PHISHGUARD FRONTEND
// PART 1 OF 2
// =========================================================


// =========================================================
// GLOBAL VARIABLES
// =========================================================

let currentAnalysisType = "url";
let isAnalyzing = false;


// =========================================================
// DOM HELPERS
// =========================================================

function getElement(id) {
    return document.getElementById(id);
}


function showElement(element) {
    if (element) {
        element.style.display = "";
    }
}


function hideElement(element) {
    if (element) {
        element.style.display = "none";
    }
}


// =========================================================
// ANALYSIS TYPE SELECTOR
// =========================================================

function setupAnalysisSelector() {

    const selector = getElement("analysisType");

    if (!selector) {
        return;
    }


    selector.addEventListener(
        "change",
        function () {

            currentAnalysisType = this.value;

            updateAnalysisForm();
        }
    );


    currentAnalysisType = selector.value;

    updateAnalysisForm();
}


// =========================================================
// UPDATE FORM
// =========================================================

function updateAnalysisForm() {

    const urlSection = getElement(
        "urlAnalysisSection"
    );

    const emailSection = getElement(
        "emailAnalysisSection"
    );

    const urlInput = getElement(
        "urlInput"
    );

    const emailBody = getElement(
        "content"
    );


    if (currentAnalysisType === "email") {

        showElement(emailSection);

        hideElement(urlSection);

        if (emailBody) {
            emailBody.focus();
        }

    } else {

        showElement(urlSection);

        hideElement(emailSection);

        if (urlInput) {
            urlInput.focus();
        }
    }
}


// =========================================================
// FIND INPUT VALUE
// =========================================================

function getFirstAvailableValue(ids) {

    for (const id of ids) {

        const element = getElement(id);

        if (
            element &&
            typeof element.value === "string"
        ) {

            return element.value.trim();
        }
    }

    return "";
}


// =========================================================
// COLLECT ANALYSIS DATA
// =========================================================

function collectAnalysisData() {

    if (currentAnalysisType === "email") {

        const sender = getFirstAvailableValue([
            "senderEmail",
            "sender",
            "emailSender"
        ]);


        const replyTo = getFirstAvailableValue([
            "replyToEmail",
            "replyTo",
            "emailReplyTo"
        ]);


        const subject = getFirstAvailableValue([
            "emailSubject",
            "subject"
        ]);


        const content = getFirstAvailableValue([
            "content",
            "emailBody",
            "emailContent",
            "messageBody"
        ]);


        return {
            type: "email",
            sender: sender,
            reply_to: replyTo,
            subject: subject,
            content: content
        };

    }


    const url = getFirstAvailableValue([
        "urlInput",
        "url",
        "websiteUrl"
    ]);


    return {
        type: "url",
        sender: "",
        reply_to: "",
        subject: "",
        content: url
    };
}


// =========================================================
// VALIDATE INPUT
// =========================================================

function validateAnalysisData(data) {

    if (data.type === "url") {

        if (!data.content) {

            showNotification(
                "Please enter a URL to analyze.",
                "error"
            );

            return false;
        }


        return true;
    }


    if (!data.content) {

        showNotification(
            "Please enter the email message.",
            "error"
        );

        return false;
    }


    return true;
}


// =========================================================
// ANALYZE BUTTON
// =========================================================

function setupAnalyzeButton() {

    const buttons = [
        getElement("analyzeButton"),
        getElement("analyzeBtn"),
        getElement("analyzeThreat"),
        getElement("analyzeThreatBtn")
    ];


    buttons.forEach(
        function (button) {

            if (!button) {
                return;
            }


            button.addEventListener(
                "click",
                function (event) {

                    event.preventDefault();

                    runAnalysis();
                }
            );
        }
    );
}


// =========================================================
// RUN ANALYSIS
// =========================================================

async function runAnalysis() {

    if (isAnalyzing) {
        return;
    }


    const data = collectAnalysisData();


    if (!validateAnalysisData(data)) {
        return;
    }


    isAnalyzing = true;

    setAnalyzeButtonState(true);

    showLoading();


    try {

        const response = await fetch(
            "/analyze",
            {
                method: "POST",

                headers: {
                    "Content-Type":
                        "application/json"
                },

                body: JSON.stringify(data)
            }
        );


        const result = await response.json();


        if (!response.ok) {

            throw new Error(
                result.message ||
                "Analysis failed."
            );
        }


        displayAnalysisResult(
            result
        );


        loadStatistics();

        loadHistory();


    } catch (error) {

        console.error(
            "Analysis error:",
            error
        );


        showNotification(
            error.message ||
            "Unable to analyze the content.",
            "error"
        );


    } finally {

        isAnalyzing = false;

        setAnalyzeButtonState(false);

        hideLoading();
    }
}


// =========================================================
// ANALYZE BUTTON STATE
// =========================================================

function setAnalyzeButtonState(
    analyzing
) {

    const buttons = [
        getElement("analyzeButton"),
        getElement("analyzeBtn"),
        getElement("analyzeThreat"),
        getElement("analyzeThreatBtn")
    ];


    buttons.forEach(
        function (button) {

            if (!button) {
                return;
            }


            button.disabled = analyzing;


            if (analyzing) {

                button.dataset.originalText =
                    button.innerText;

                button.innerText =
                    "Analyzing...";

            } else {

                button.innerText =
                    button.dataset.originalText ||
                    "Analyze";
            }
        }
    );
}


// =========================================================
// LOADING DISPLAY
// =========================================================

function showLoading() {

    const loading = getElement(
        "loading"
    );

    if (loading) {
        showElement(loading);
    }


    const result = getElement(
        "result"
    );

    if (result) {
        hideElement(result);
    }
}


function hideLoading() {

    const loading = getElement(
        "loading"
    );

    if (loading) {
        hideElement(loading);
    }
}


// =========================================================
// RESULT DISPLAY
// =========================================================

function displayAnalysisResult(
    result
) {

    const resultContainer =
        getElement("result");


    if (!resultContainer) {

        console.log(
            "Analysis result:",
            result
        );

        return;
    }


    showElement(
        resultContainer
    );


    const riskScore =
        Number(
            result.risk_score || 0
        );


    const status =
        result.status ||
        "Unknown Risk";


    const message =
        result.message ||
        "Analysis completed.";


    const recommendation =
        result.recommendation ||
        "";


    const icon =
        result.icon ||
        "🔎";


    resultContainer.innerHTML = "";


    const wrapper =
        document.createElement(
            "div"
        );


    wrapper.className =
        "analysis-result";


    const iconElement =
        document.createElement(
            "div"
        );


    iconElement.className =
        "result-icon";

    iconElement.textContent =
        icon;


    const title =
        document.createElement(
            "h2"
        );


    title.textContent =
        status;


    const score =
        document.createElement(
            "div"
        );


    score.className =
        "risk-score";


    score.innerHTML =
        `<strong>${riskScore}</strong>/100`;


    const messageElement =
        document.createElement(
            "p"
        );


    messageElement.textContent =
        message;


    wrapper.appendChild(
        iconElement
    );

    wrapper.appendChild(
        title
    );

    wrapper.appendChild(
        score
    );

    wrapper.appendChild(
        messageElement
    );


    resultContainer.appendChild(
        wrapper
    );


    displayFindings(
        result.findings || [],
        resultContainer
    );


    displayRecommendation(
        recommendation,
        resultContainer
    );


    resultContainer.scrollIntoView({
        behavior: "smooth",
        block: "start"
    });
}


// =========================================================
// DISPLAY FINDINGS
// =========================================================

function displayFindings(
    findings,
    container
) {

    const section =
        document.createElement(
            "div"
        );


    section.className =
        "threat-findings";


    const heading =
        document.createElement(
            "h3"
        );


    heading.textContent =
        "Threat Indicators Detected";


    section.appendChild(
        heading
    );


    if (!findings.length) {

        const empty =
            document.createElement(
                "p"
            );

        empty.textContent =
            "No specific threat indicators were detected.";

        section.appendChild(
            empty
        );


        container.appendChild(
            section
        );

        return;
    }


    const list =
        document.createElement(
            "ul"
        );


    findings.forEach(
        function (finding) {

            const item =
                document.createElement(
                    "li"
                );


            item.textContent =
                finding;


            list.appendChild(
                item
            );
        }
    );


    section.appendChild(
        list
    );


    container.appendChild(
        section
    );
}


// =========================================================
// DISPLAY RECOMMENDATION
// =========================================================

function displayRecommendation(
    recommendation,
    container
) {

    if (!recommendation) {
        return;
    }


    const section =
        document.createElement(
            "div"
        );


    section.className =
        "security-recommendation";


    const heading =
        document.createElement(
            "h3"
        );


    heading.textContent =
        "Security Recommendation";


    const text =
        document.createElement(
            "p"
        );


    text.textContent =
        recommendation;


    section.appendChild(
        heading
    );


    section.appendChild(
        text
    );


    container.appendChild(
        section
    );
}

// =========================================================
// NOTIFICATION SYSTEM
// =========================================================

function showNotification(
    message,
    type = "info"
) {

    let notification =
        getElement("notification");


    if (!notification) {

        notification =
            document.createElement("div");

        notification.id =
            "notification";

        document.body.appendChild(
            notification
        );
    }


    notification.textContent =
        message;


    notification.className =
        `notification ${type}`;


    showElement(
        notification
    );


    setTimeout(
        function () {

            hideElement(
                notification
            );

        },
        4000
    );
}


// =========================================================
// CLEAR FORM
// =========================================================

function clearAnalysisForm() {

    const inputIds = [
        "urlInput",
        "url",
        "websiteUrl",
        "senderEmail",
        "sender",
        "emailSender",
        "replyToEmail",
        "replyTo",
        "emailReplyTo",
        "emailSubject",
        "content",
        "subject",
        "emailBody",
        "emailContent",
        "messageBody"
    ];


    inputIds.forEach(
        function (id) {

            const element =
                getElement(id);

            if (element) {
                element.value = "";
            }
        }
    );


    const result =
        getElement("result");

    if (result) {
        hideElement(result);
        result.innerHTML = "";
    }


    showNotification(
        "Analysis form cleared.",
        "info"
    );
}


// =========================================================
// CLEAR BUTTON
// =========================================================

function setupClearButton() {

    const buttons = [
        getElement("clearButton"),
        getElement("clearBtn"),
        getElement("resetButton"),
        getElement("resetBtn")
    ];


    buttons.forEach(
        function (button) {

            if (!button) {
                return;
            }


            button.addEventListener(
                "click",
                function (event) {

                    event.preventDefault();

                    clearAnalysisForm();
                }
            );
        }
    );
}


// =========================================================
// LOAD STATISTICS
// =========================================================

async function loadStatistics() {

    try {

        const response =
            await fetch(
                "/statistics"
            );


        if (!response.ok) {
            return;
        }


        const statistics =
            await response.json();


        updateStatistic(
            [
                "totalScans",
                "total-scans",
                "totalScansCount"
            ],
            statistics.total_scans
        );


        updateStatistic(
            [
                "highRisk",
                "high-risk",
                "highRiskCount"
            ],
            statistics.high_risk
        );


        updateStatistic(
            [
                "criticalRisk",
                "critical-risk",
                "criticalRiskCount"
            ],
            statistics.critical_risk
        );


        updateStatistic(
            [
                "lowRisk",
                "low-risk",
                "lowRiskCount"
            ],
            statistics.low_risk
        );


        updateStatistic(
            [
                "averageRisk",
                "average-risk",
                "averageRiskCount"
            ],
            statistics.average_risk
        );


    } catch (error) {

        console.error(
            "Statistics error:",
            error
        );
    }
}


// =========================================================
// UPDATE STATISTIC
// =========================================================

function updateStatistic(
    ids,
    value
) {

    for (const id of ids) {

        const element =
            getElement(id);


        if (element) {

            element.textContent =
                value ?? 0;

            return;
        }
    }
}


// =========================================================
// LOAD HISTORY
// =========================================================

async function loadHistory() {

    try {

        const response =
            await fetch(
                "/history"
            );


        if (!response.ok) {
            return;
        }


        const scans =
            await response.json();


        displayHistory(
            scans
        );


    } catch (error) {

        console.error(
            "History error:",
            error
        );
    }
}


// =========================================================
// DISPLAY HISTORY
// =========================================================

function displayHistory(
    scans
) {

    const containers = [
        getElement("scanHistory"),
        getElement("historyList"),
        getElement("recentScans")
    ];


    const container =
        containers.find(
            element => element !== null
        );


    if (!container) {
        return;
    }


    container.innerHTML = "";


    if (!scans.length) {

        const empty =
            document.createElement("p");

        empty.textContent =
            "No scans yet.";

        container.appendChild(
            empty
        );

        return;
    }


    scans.forEach(
        function (scan) {

            const item =
                document.createElement(
                    "div"
                );


            item.className =
                "history-item";


            item.dataset.scanId =
                scan.id;


            const type =
                document.createElement(
                    "span"
                );


            type.textContent =
                formatAnalysisType(
                    scan.analysis_type
                );


            const score =
                document.createElement(
                    "span"
                );


            score.textContent =
                `${scan.risk_score}/100`;


            const status =
                document.createElement(
                    "span"
                );


            status.textContent =
                scan.status;


            const date =
                document.createElement(
                    "span"
                );


            date.textContent =
                scan.created_at || "";


            item.appendChild(type);

            item.appendChild(score);

            item.appendChild(status);

            item.appendChild(date);


            item.addEventListener(
                "click",
                function () {

                    loadScanDetails(
                        scan.id
                    );
                }
            );


            container.appendChild(
                item
            );
        }
    );
}


// =========================================================
// FORMAT ANALYSIS TYPE
// =========================================================

function formatAnalysisType(
    type
) {

    if (!type) {
        return "Analysis";
    }


    if (type.toLowerCase() === "email") {
        return "Email";
    }


    if (type.toLowerCase() === "url") {
        return "URL";
    }


    return type;
}


// =========================================================
// LOAD INDIVIDUAL SCAN
// =========================================================

async function loadScanDetails(
    scanId
) {

    try {

        const response =
            await fetch(
                `/history/${scanId}`
            );


        if (!response.ok) {

            throw new Error(
                "Unable to load scan details."
            );
        }


        const scan =
            await response.json();


        displayAnalysisResult({
            status: scan.status,
            icon: scan.icon,
            message: scan.message,
            risk_score: scan.risk_score,
            findings: scan.findings,
            recommendation:
                scan.recommendation,
            analysis_type:
                scan.analysis_type
        });


    } catch (error) {

        console.error(
            "Scan details error:",
            error
        );


        showNotification(
            "Unable to load scan details.",
            "error"
        );
    }
}


// =========================================================
// MOBILE NAVIGATION
// =========================================================

function setupMobileNavigation() {

    const menuButton =
        getElement("menuButton") ||
        getElement("hamburger") ||
        getElement("hamburgerButton");


    const navigation =
        getElement("navigation") ||
        getElement("navMenu") ||
        getElement("mobileMenu");


    if (!menuButton || !navigation) {
        return;
    }


    menuButton.addEventListener(
        "click",
        function () {

            navigation.classList.toggle(
                "active"
            );

            menuButton.classList.toggle(
                "active"
            );
        }
    );
}


// =========================================================
// TAB / SECTION NAVIGATION
// =========================================================

function setupSectionNavigation() {

    const links =
        document.querySelectorAll(
            "[data-section]"
        );


    links.forEach(
        function (link) {

            link.addEventListener(
                "click",
                function (event) {

                    const sectionId =
                        this.dataset.section;


                    if (!sectionId) {
                        return;
                    }


                    const section =
                        getElement(
                            sectionId
                        );


                    if (!section) {
                        return;
                    }


                    event.preventDefault();


                    section.scrollIntoView({
                        behavior: "smooth"
                    });
                }
            );
        }
    );
}


// =========================================================
// KEYBOARD SHORTCUT
// =========================================================

function setupKeyboardShortcuts() {

    document.addEventListener(
        "keydown",
        function (event) {

            // Ctrl + Enter = Analyze
            if (
                event.ctrlKey &&
                event.key === "Enter"
            ) {

                event.preventDefault();

                runAnalysis();
            }


            // Escape = clear
            if (
                event.key === "Escape"
            ) {

                const result =
                    getElement("result");

                if (result) {
                    hideElement(result);
                }
            }
        }
    );
}


// =========================================================
// INITIALIZE APPLICATION
// =========================================================

function initializeApplication() {

    setupAnalysisSelector();

    setupAnalyzeButton();

    setupClearButton();

    setupMobileNavigation();

    setupSectionNavigation();

    setupKeyboardShortcuts();

    loadStatistics();

    loadHistory();
}


// =========================================================
// START WHEN PAGE IS READY
// =========================================================

if (
    document.readyState === "loading"
) {

    document.addEventListener(
        "DOMContentLoaded",
        initializeApplication
    );

} else {

    initializeApplication();
}