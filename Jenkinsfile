// Jenkinsfile - CI pipeline for devasc-config-auditor (declarative syntax).
// Runs on Windows (bat) AND Linux (sh) agents. Every commit pushed to GitHub
// triggers: checkout -> setup -> lint -> unit tests -> offline audit demo
// -> (optional) live audit -> JUnit report + Webex message.

// ---------------------------------------------------------------------------
// Helpers. They live OUTSIDE pipeline {} and are called from steps.
// ---------------------------------------------------------------------------

// Run a shell command: "sh" on Linux, "bat" on Windows. Fails the stage on a non-zero exit.
def runCmd(String cmd) {
    if (isUnix()) { sh cmd } else { bat cmd }
}

// Same, but returns the exit code instead of failing (we need exit 1 = "drift found").
int runStatus(String cmd) {
    if (isUnix()) {
        return sh(script: cmd, returnStatus: true)
    }
    return bat(script: cmd, returnStatus: true)
}

// Same, but returns the printed text. The "@" stops cmd.exe from echoing the command itself.
String runOut(String cmd) {
    if (isUnix()) {
        return sh(script: cmd, returnStdout: true).trim()
    }
    return bat(script: '@' + cmd, returnStdout: true).trim()
}

// The Cisco-IOS-XE-native revision a baseline was written for, read from its
// "content-schema" (RFC 9195), e.g. "Cisco-IOS-XE-native@2025-07-01" -> "2025-07-01".
// One place to change: re-recording a baseline updates the offline runs too (#22).
// Only the content-schema "module" list counts, not a note that mentions a revision.
// (readJSON would need the extra Pipeline Utility Steps plugin.)
@NonCPS
String nativeRevision(String baselineJson) {
    def m = baselineJson =~ /"content-schema"\s*:\s*\{\s*"module"\s*:\s*\[[^\]]*?"Cisco-IOS-XE-native@(\d{4}-\d{2}-\d{2})"/
    return m.find() ? m.group(1) : null
}

// Path of the Python inside our virtual environment (differs per OS).
String venvPy() {
    return isUnix() ? '.venv/bin/python' : '.venv\\Scripts\\python.exe'
}

pipeline {
    agent any

    options {
        skipDefaultCheckout(true)                      // we do our own Checkout stage below
        timestamps()                                   // Timestamper plugin (in "suggested plugins")
        buildDiscarder(logRotator(numToKeepStr: '20')) // keep only the last 20 builds
        timeout(time: 15, unit: 'MINUTES')             // never hang forever
        disableConcurrentBuilds()                      // one build at a time
    }

    triggers {
        // githubPush(): GitHub calls Jenkins the moment you push (instant, needs the webhook).
        // pollSCM: Jenkins asks GitHub every ~5 minutes "anything new?". It is the safety net
        // for when the webhook cannot reach us (for example the free ngrok URL changed).
        githubPush()
        pollSCM('H/5 * * * *')
    }

    parameters {
        booleanParam(name: 'LIVE_AUDIT', defaultValue: false,
                     description: 'Audit the real IOS XE device (needs the netconf-device credential)')
    }

    environment {
        PYTHONUTF8 = '1'                               // so rich tables print fine on Windows
        PYTHONIOENCODING = 'utf-8'
        COLUMNS = '120'                                // keep rich tables from wrapping in the log
        NETCONF_HOST = 'devnetsandboxiosxec8k.cisco.com' // DevNet Catalyst 8000v Always-On (Live audit)
        // Two baselines: the golden one matches the hand-built test fixtures (offline demo),
        // the sandbox one holds the real router's own values (live audit).
        OFFLINE_BASELINE = 'baseline/golden-baseline.json'
        LIVE_BASELINE = 'baseline/sandbox-baseline.json'
    }

    stages {

        stage('Checkout') {
            steps {
                checkout scm
                // Start every build with an empty reports/ folder, so a build that stops early
                // never publishes test results or exports left over from the previous build.
                dir('reports') { deleteDir() }
                script {
                    // cmd.exe eats a lone %, so on Windows the format letters need %% (doubled).
                    String pct = isUnix() ? '%' : '%%'
                    env.GIT_SHORT = runOut("git log -1 --pretty=format:${pct}h")
                    env.GIT_WHO = runOut("git log -1 --pretty=format:${pct}an").replace('"', '')
                    echo "Commit ${env.GIT_SHORT} by ${env.GIT_WHO}"
                }
            }
        }

        stage('Setup') {
            steps {
                script {
                    // Linux usually calls it python3, Windows calls it python.
                    runCmd((isUnix() ? 'python3' : 'python') + ' -m venv .venv')
                    runCmd(venvPy() + ' -m pip install --upgrade pip')
                    runCmd(venvPy() + ' -m pip install -r requirements-dev.txt')
                }
            }
        }

        stage('Lint') {
            steps {
                script { runCmd(venvPy() + ' -m ruff check .') }
            }
        }

        stage('Unit tests') {
            steps {
                // Writes the JUnit XML that Jenkins turns into the test-result graph.
                script {
                    runCmd(venvPy() + ' -m pytest -q --junitxml=reports/junit.xml --cov=. --cov-config=.coveragerc --cov-report=xml:reports/coverage.xml')
                }
            }
        }

        stage('Offline audit demo') {
            // No network needed: audits saved device replies. Exit 1 = drift (expected for the
            // "drift" file), exit 0 = compliant (expected for the "compliant" file).
            steps {
                script {
                    // A saved reply has no device to ask, so the revision comes from the baseline.
                    String rev = nativeRevision(readFile(env.OFFLINE_BASELINE))
                    if (!rev) {
                        error "No Cisco-IOS-XE-native@YYYY-MM-DD module in ${env.OFFLINE_BASELINE}"
                    }
                    echo "Offline model revision (from ${env.OFFLINE_BASELINE}): ${rev}"
                    int rc = runStatus(venvPy() + " main.py audit --offline tests/fixtures/running_drift.xml --revision ${rev} --out-dir reports --export json")
                    if (rc != 1) {
                        error "Drift fixture should exit 1 (drift found) but exited ${rc}"
                    }
                    rc = runStatus(venvPy() + " main.py audit --offline tests/fixtures/running_compliant.xml --revision ${rev} --out-dir reports --export json")
                    if (rc != 0) {
                        error "Compliant fixture should exit 0 but exited ${rc}"
                    }
                    echo 'Offline audit behaves as expected (drift -> 1, compliant -> 0).'
                }
            }
        }

        stage('Live audit') {
            when { expression { params.LIVE_AUDIT } }
            steps {
                // All secrets come from Jenkins credentials and are masked in the log.
                // The Webex pair lets --notify send the L1 drift alert.
                withCredentials([usernamePassword(credentialsId: 'netconf-device',
                                                  usernameVariable: 'NETCONF_USERNAME',
                                                  passwordVariable: 'NETCONF_PASSWORD'),
                                 string(credentialsId: 'webex-bot-token', variable: 'WEBEX_BOT_TOKEN'),
                                 string(credentialsId: 'webex-room-id', variable: 'WEBEX_ROOM_ID')]) {
                    script {
                        int rc = runStatus(venvPy() + " main.py audit --baseline ${env.LIVE_BASELINE} --notify --export json,html")
                        if (rc == 1) {
                            // unstable() marks this stage yellow in Stage View as well as the build,
                            // so it is clear in the demo where the drift came from.
                            unstable(message: 'Live audit: drift found (build marked UNSTABLE, not failed)')
                        } else if (rc != 0) {
                            error "Live audit failed with exit code ${rc} (config or NETCONF error)"
                        }
                    }
                }
            }
        }
    }

    post {
        always {
            // Test results graph + downloadable reports.
            junit allowEmptyResults: true, testResults: 'reports/junit.xml'
            archiveArtifacts artifacts: 'reports/**', allowEmptyArchive: true

            // Webex message. A problem here must never change the build result.
            script {
                try {
                    withCredentials([string(credentialsId: 'webex-bot-token', variable: 'WEBEX_BOT_TOKEN'),
                                     string(credentialsId: 'webex-room-id', variable: 'WEBEX_ROOM_ID')]) {
                        // Values go through environment variables, so quoting is safe on sh and bat,
                        // and the token is never written into the command line.
                        withEnv(["NOTIFY_STATUS=${currentBuild.currentResult}",
                                 "NOTIFY_COMMIT=${env.GIT_SHORT ?: 'unknown'}",
                                 "NOTIFY_AUTHOR=${env.GIT_WHO ?: 'unknown'}"]) {
                            String py = fileExists(venvPy()) ? venvPy() : (isUnix() ? 'python3' : 'python')
                            String junitArg = fileExists('reports/junit.xml') ? ' --junit reports/junit.xml' : ''
                            String cmd = isUnix()
                                ? py + ' webex_notifier.py build --status "$NOTIFY_STATUS" --job "$JOB_NAME" --build "$BUILD_NUMBER" --commit "$NOTIFY_COMMIT" --author "$NOTIFY_AUTHOR" --url "$BUILD_URL"' + junitArg
                                : py + ' webex_notifier.py build --status "%NOTIFY_STATUS%" --job "%JOB_NAME%" --build "%BUILD_NUMBER%" --commit "%NOTIFY_COMMIT%" --author "%NOTIFY_AUTHOR%" --url "%BUILD_URL%"' + junitArg
                            runStatus(cmd) // exit code ignored on purpose
                        }
                    }
                } catch (err) {
                    echo "Webex notification skipped: ${err.getClass().getSimpleName()} (are the webex credentials created?)"
                }
            }
        }
    }
}
