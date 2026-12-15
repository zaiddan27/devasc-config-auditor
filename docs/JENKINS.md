# Jenkins CI setup

Goal: every `git push` to GitHub starts a Jenkins build that lints the code, runs the tests, runs the offline audit demo and sends a Webex message. The pipeline is the `Jenkinsfile` in the repo root. It runs on Windows and Linux.

Pick one option:

- **Option A**: Jenkins on your Windows laptop (recommended, easiest to film).
- **Option B**: Jenkins in Docker inside the DEVASC VM (as in the NetAcad lab).

## Option A: Windows laptop

### A1. Install Java 21

Jenkins LTS supports Java 17 and 21. Java 22 is **not** supported, so install Temurin 21 next to it.

```powershell
winget install EclipseAdoptium.Temurin.21.JDK
```

Close and reopen PowerShell, then find the exact path (it contains the version number):

```powershell
Get-ChildItem "C:\Program Files\Eclipse Adoptium" | Select-Object Name
# example result: jdk-21.0.13.11-hotspot
```

Check it:

```powershell
$JAVA = (Get-ChildItem "C:\Program Files\Eclipse Adoptium\jdk-21*" | Select-Object -First 1).FullName + "\bin\java.exe"
& $JAVA -version
```

### A2. Download and start Jenkins

```powershell
mkdir C:\jenkins -Force
cd C:\jenkins
Invoke-WebRequest https://get.jenkins.io/war-stable/latest/jenkins.war -OutFile jenkins.war
& $JAVA -jar jenkins.war --httpPort=8080
```

Leave this window open: it is the Jenkins server. Python must be on the PATH of this window, so check `python --version` **before** starting. (Stop Jenkins with Ctrl+C.)

### A3. Unlock and install plugins

1. Open <http://localhost:8080>.
2. The first-run password is printed in the console and stored in `C:\Users\<you>\.jenkins\secrets\initialAdminPassword`.
3. Choose **Install suggested plugins**. This gives you Git, Pipeline, JUnit, Credentials Binding and Timestamper.
4. Create your admin user.
5. Open **Manage Jenkins > Plugins > Available plugins**, search **GitHub** and install **GitHub plugin** if it is not already installed. Restart if asked.

## Option B: DEVASC VM with Docker

```bash
docker run -d --name jenkins -p 8080:8080 -p 50000:50000 \
  -v jenkins_home:/var/jenkins_home jenkins/jenkins:lts-jdk21
docker logs jenkins          # the first-run password is printed here
```

The Jenkins image has no Python. Install it as root (the build itself still runs as the `jenkins` user):

```bash
docker exec -u root jenkins bash -c "apt-get update && apt-get install -y python3 python3-venv python3-pip git"
```

Then continue with A3 at <http://localhost:8080>. In the VM, use ngrok inside the VM for the webhook (section 4), or rely on Poll SCM.

## 1. Create the credentials

**Manage Jenkins > Credentials > System > Global credentials (unrestricted) > Add Credentials.** The IDs must match exactly.

| ID | Kind | Value |
|---|---|---|
| `netconf-device` | Username with password | Your own login for the DevNet Catalyst 8000v Always-On sandbox (only used when `LIVE_AUDIT` is ticked). It changes each time the sandbox is launched again. |
| `webex-bot-token` | Secret text | Webex bot access token |
| `webex-room-id` | Secret text | Webex room ID |

If a Webex credential is missing, the build still passes and the log says the notification was skipped.

## 2. Create the job

1. **New Item**, name `devasc-config-auditor`, choose **Pipeline**, OK.
2. Under **Build Triggers** tick **GitHub hook trigger for GITScm polling**.
3. Under **Pipeline** set **Definition** to **Pipeline script from SCM**.
4. **SCM**: Git. **Repository URL**: `https://github.com/zaiddan27/devasc-config-auditor.git`.
5. **Branch Specifier**: `*/main`. **Script Path**: `Jenkinsfile`. Save.
6. Click **Build Now** once. The first run also registers the triggers written in the `Jenkinsfile`.

Optional: a **Multibranch Pipeline** job builds every branch and pull request with the same `Jenkinsfile`.

## 3. Check the build

All stages should go green: Checkout, Setup, Lint, Unit tests, Offline audit demo. "Live audit" is skipped unless you use **Build with Parameters** and tick `LIVE_AUDIT`. The live run audits `devnetsandboxiosxec8k.cisco.com` against `baseline/sandbox-baseline.json` (the real router's own values); the offline demo uses `baseline/golden-baseline.json`, which matches the test fixtures. A live run that finds drift is marked yellow (UNSTABLE), not red, and the L1 drift alert is sent to Webex (`--notify`; the build result stays the same even if Webex is down), so the three credentials in step 1 must all exist.

## 4. GitHub webhook with ngrok

GitHub cannot reach `localhost`, so ngrok gives Jenkins a public address.

```powershell
ngrok http 8080
```

1. Copy the `https://<id>.ngrok-free.app` forwarding URL.
2. GitHub repo **Settings > Webhooks > Add webhook**.
3. **Payload URL**: `https://<id>.ngrok-free.app/github-webhook/` (the trailing slash matters).
4. **Content type**: `application/json`. **Which events**: Just the push event. Add webhook.
5. Open the webhook, **Recent Deliveries**: a green tick with response `200` means it works.

The free ngrok URL changes every restart, so update the webhook each time. If you forget, Poll SCM still starts the build within about 5 minutes.

## 5. Demo script for the video

1. Show Jenkins with the job and ngrok running.
2. Make a small change (for example a comment in `README.md`), then:
   ```powershell
   git add -A; git commit -m "Demo: trigger CI"; git push
   ```
3. Show GitHub **Settings > Webhooks > Recent Deliveries** with the 200 response.
4. Switch to Jenkins: a new build starts by itself. Open **Stage View** and walk through the stages.
5. Open the build: **Test Result** (the graph), **Console Output** (commit and author line), **Build Artifacts** (`reports/`).
6. Show the Webex message in the room.

## 6. Check the Jenkinsfile before pushing (optional)

Jenkins can lint a pipeline for you. With the server running (a user API token replaces the password; the crumb is a CSRF token):

```powershell
$u = "admin:<api-token>"
$crumb = curl.exe -s -u $u "http://localhost:8080/crumb-issuer/api/json" | ConvertFrom-Json
curl.exe -s -u $u -H "$($crumb.crumbRequestField): $($crumb.crumb)" -X POST -F "jenkinsfile=<Jenkinsfile" http://localhost:8080/pipeline-model-converter/validate
# expected: Jenkinsfile successfully validated.
```

(The crumb is bound to a session on some setups; if it is rejected, validate through the job's **Replay** page instead.)

## Troubleshooting

| Problem | Cause and fix |
|---|---|
| `'python' is not recognized` / `python3: not found` | Python is not on the PATH of the Jenkins process. Windows: install Python for all users, restart Jenkins from a new PowerShell. Docker: run the `apt-get install` command above. |
| `No module named venv` / `ensurepip` error (Linux) | Install `python3-venv`. |
| Jenkins will not start, "Running with Java 22 ... not supported" | Use Java 17 or 21: run with the Temurin 21 `java.exe` path from step A1. |
| Webhook shows 403 | Wrong URL. Use `/github-webhook/` exactly. That endpoint needs no CSRF crumb. A missing trailing slash can also give 302/404. |
| Webhook shows 200 but no build | Job must have **GitHub hook trigger for GITScm polling** ticked and the first build must have run once. Branch must match `*/main`. |
| Webhook delivery times out | ngrok not running, or the URL changed. Restart ngrok and update the webhook. |
| ngrok "Visit Site" warning page | Only shown to browsers. Webhooks are not affected. |
| Offline audit demo fails with R00 (compliant file exits 1) | The stage reads the model revision from the `content-schema` of `baseline/golden-baseline.json` (`Cisco-IOS-XE-native@YYYY-MM-DD`). Check that line is there and that the fixtures were written for that revision. |
| `Webex notification skipped` | Create `webex-bot-token` and `webex-room-id` (Secret text) with those exact IDs. |
| `Live audit` fails with exit 2 | Missing or wrong `netconf-device` credential, or the device is unreachable. Live audit also needs `webex-bot-token` and `webex-room-id`. |
| Build waits forever for an executor | An earlier build is still running (`disableConcurrentBuilds`). Abort it. |

## Sources

- Pipeline syntax: <https://www.jenkins.io/doc/book/pipeline/syntax/>
- Pipeline with Jenkinsfile: <https://www.jenkins.io/doc/book/pipeline/jenkinsfile/>
- Java support policy: <https://www.jenkins.io/doc/book/platform-information/support-policy-java/>
- Running Jenkins (WAR, Docker): <https://www.jenkins.io/doc/book/installing/>
- Jenkins downloads (LTS WAR): <https://get.jenkins.io/war-stable/latest/jenkins.war>
- GitHub plugin: <https://plugins.jenkins.io/github/>
- Credentials Binding plugin: <https://plugins.jenkins.io/credentials-binding/>
- Declarative Pipeline linter: <https://www.jenkins.io/doc/book/pipeline/development/#linter>
- GitHub webhooks: <https://docs.github.com/en/webhooks>
- ngrok docs: <https://ngrok.com/docs/getting-started/>
- Temurin on winget: `winget search EclipseAdoptium.Temurin.21.JDK`
