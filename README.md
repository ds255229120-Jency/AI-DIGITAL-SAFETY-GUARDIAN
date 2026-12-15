# 🛡️ AI Digital Safety Guardian

**An Android-based real-time intelligent threat detection and alert system using Machine Learning and Natural Language Processing.**

The project has three parts that share one detection engine:

| Part | Folder | Technology | What it does |
|---|---|---|---|
| Detection engine | `engine/` | Plain JavaScript (no dependencies) | NLP pattern analysis, trained Naive Bayes classifier, phishing URL model, e-mail checks, adaptive risk fusion, explanations |
| Backend + web dashboard | `backend/` | Node.js + Express (only dependency: `express`) | REST API under `/api/...`, accounts, device registration, threat history, analytics, threat intelligence, and the dashboard (plain HTML/CSS/JS) |
| Android app | `mobile/` | React Native 0.89 + Kotlin native module | Reads notifications after the user grants access, analyses them **on the phone**, shows real-time alerts, and syncs approved metadata |
| ML scripts | `ml/` | Node.js | Training, threshold optimisation and evaluation (accuracy, precision, recall, F1, FPR, PR-AUC, latency, memory) |

---

## Contents

1. [Features (mapped to the project modules)](#1-features-mapped-to-the-project-modules)
2. [Architecture](#2-architecture)
3. [Folder structure](#3-folder-structure)
4. [Honest notes: what is ML, what is rule-based, what was not tested](#4-honest-notes)
5. [Prerequisites](#5-prerequisites)
6. [Install](#6-install)
7. [Run locally](#7-run-locally)
8. [How the frontend and backend connect](#8-how-the-frontend-and-backend-connect)
9. [Turning on notification monitoring (permission flow)](#9-turning-on-notification-monitoring-permission-flow)
10. [Training and evaluating the models](#10-training-and-evaluating-the-models)
11. [Push the code to GitHub](#11-push-the-code-to-github)
12. [Deploy the backend and dashboard](#12-deploy-the-backend-and-dashboard)
13. [Build and release the Android app](#13-build-and-release-the-android-app)
14. [Verify the deployment](#14-verify-the-deployment)
15. [API reference](#15-api-reference)
16. [Analysis result format](#16-analysis-result-format)
17. [Troubleshooting](#17-troubleshooting)
18. [Security and privacy](#18-security-and-privacy)

---

## 1. Features (mapped to the project modules)

| Module | Where | Implementation |
|---|---|---|
| 1. Registration & authentication | `backend/src/routes/auth.js`, `devices.js`, `mobile/src/screens/WelcomeScreen.js` | Register / login with scrypt-hashed passwords and signed JWT tokens, device registration, profile + password change, account deletion. An account is optional on the phone. |
| 2. Automatic notification monitoring | `mobile/android/.../GuardianNotificationListener.kt` | Android `NotificationListenerService`; only apps the user selects (SMS apps, WhatsApp, e-mail apps, other chat apps); skips summaries, duplicates and own alerts. |
| 3. Scam message detection (NLP) | `engine/textFeatures.js`, `engine/naiveBayes.js` | Text normalisation (look-alike characters, unicode tricks), 20+ explainable linguistic signals, and a trained 3-class Multinomial Naive Bayes classifier (legitimate / spam / fraud) using unigrams + bigrams. |
| 4. Phishing URL detection | `engine/urlAnalyzer.js`, `backend/src/services/threatIntel.js` | URL extraction, own URL parser, 18 lexical features (IP host, `@` trick, punycode, risky TLDs, shorteners, typosquatting by edit distance, brand impersonation, random-looking domains, executables…), logistic scoring, plus threat intelligence (local blocklist, Google Safe Browsing, URLhaus). |
| 5. E-mail threat detection | `engine/emailAnalyzer.js` | Display-name spoofing, look-alike sender domains, free-mail brand impersonation, Reply-To mismatch, dangerous attachments, fake "Re:" subjects – plus the body text and link analysis. E-mail app notifications are analysed too. |
| 6. Adaptive threat assessment | `engine/riskFusion.js`, `ml/optimize-thresholds.js` | Reliability-weighted noisy-OR fusion of all detectors + agreement bonus when independent detectors agree; weights and alert threshold tuned on a validation split (max F1 with FPR ≤ 5 %). |
| 7. Real-time security alerts | `mobile/android/.../AlertNotifier.kt`, `mobile/src/services/analysis.js` | High-priority Android notification with level, category, top reason and advice. User-selectable sensitivity. |
| 8. Web dashboard | `backend/public/` | Totals, daily / monthly charts, categories, risk-level distribution, channels, top suspicious domains, history with filters + details + feedback, model performance page, manual analyser. |
| 9. Privacy & security management | Settings screens (app + dashboard) | On-device analysis, opt-in sync of metadata only, optional redacted snippet, retention period, export, delete history, delete account. |

---

## 2. Architecture

```
 ┌──────────────────────────── Android phone ────────────────────────────┐
 │  Other apps (SMS, WhatsApp, Gmail…) post notifications                 │
 │                │                                                       │
 │                ▼  (only after the user grants Notification access)     │
 │  GuardianNotificationListener.kt  ── filters by selected apps          │
 │                │ starts                                                │
 │                ▼                                                       │
 │  ThreatAnalysisTaskService (Headless JS) ─▶ src/services/headlessTask  │
 │                                               │                        │
 │                     engine/ (same code as server) – runs ON the phone  │
 │                                               │                        │
 │           risk ≥ threshold? ──yes──▶ AlertNotifier (Android alert)     │
 │                                     └─▶ local history (SharedPrefs)    │
 │                                     └─▶ sync metadata (if allowed) ─┐  │
 └─────────────────────────────────────────────────────────────────────┼──┘
                                                                       │ HTTPS
                                          POST {base}/api/threats/sync ▼
 ┌──────────────────────────── Express server ───────────────────────────┐
 │  /api/auth  /api/devices  /api/analyze  /api/threats  /api/stats       │
 │  /api/model /api/health          │                                     │
 │  engine/ + threatIntel.js        ▼                                     │
 │                         JSON database (DATA_DIR/db.json)               │
 │  /  → web dashboard (backend/public) calling RELATIVE /api/... paths   │
 └────────────────────────────────────────────────────────────────────────┘
```

---

## 3. Folder structure

```
AI-DIGITAL-SAFETY-GUARDIAN/
├── engine/                     Shared detection engine (backend + mobile)
│   ├── index.js                analyze() – runs every detector and fuses them
│   ├── textFeatures.js         NLP: normalisation, tokens, explainable signals
│   ├── naiveBayes.js           Multinomial Naive Bayes train / predict
│   ├── urlAnalyzer.js          URL extraction, parsing, features, scoring
│   ├── emailAnalyzer.js        E-mail envelope checks
│   ├── riskFusion.js           Adaptive risk fusion, levels, recommendations
│   ├── privacy.js              Redaction, sender masking, content hashing
│   └── model/                  nb-model.json, config.json, metrics.json (generated)
├── ml/
│   ├── data/messages.tsv       Sample labelled messages (legitimate/spam/fraud)
│   ├── data/urls.tsv           Sample labelled URLs (safe/phishing)
│   ├── train.js                Train the classifier
│   ├── optimize-thresholds.js  Tune fusion weights + alert threshold (validation split)
│   ├── evaluate.js             Metrics on the test split, writes metrics.json
│   ├── dataset.js, common.js   Data loading, splits, metrics
├── backend/
│   ├── src/server.js           Starts the server, retention clean-up, graceful stop
│   ├── src/app.js              Express app: middleware, routes, dashboard
│   ├── src/config.js           Environment variables
│   ├── src/db/store.js         JSON-file database with atomic writes
│   ├── src/middleware/         Security headers, CORS, rate limit, auth, errors
│   ├── src/routes/             auth, devices, analyze, threats, stats, model
│   ├── src/services/threatIntel.js
│   ├── src/utils/              security (hashing, JWT), validation
│   ├── public/                 Web dashboard (index.html, app.js, styles.css)
│   ├── scripts/seed-demo.js    Fills a server with demo data
│   ├── test/api.test.js        API tests (node --test)
│   ├── data/blocklist.txt      Local threat-intel blocklist
│   └── .env.example
├── mobile/
│   ├── App.js                  Root component + bottom tabs
│   ├── index.js                Registers the app and the headless task
│   ├── metro.config.js         Lets the app import ../engine
│   ├── src/config.js           API base URL + monitored apps
│   ├── src/api/client.js       HTTP client (relative /api paths)
│   ├── src/context/AppContext.js  Global state and actions
│   ├── src/services/           analysis, sync, headless task
│   ├── src/native/guardian.js  Wrapper for the Kotlin module
│   ├── src/storage/storage.js  Settings, session, local history
│   ├── src/screens/            Welcome, Home, Check, History, Settings
│   ├── src/components/         UI kit, ResultView
│   └── android/app/src/main/java/com/digitalsafetyguardian/
│       ├── GuardianNotificationListener.kt  NotificationListenerService
│       ├── ThreatAnalysisTaskService.kt     Headless JS service
│       ├── GuardianModule.kt / GuardianPackage.kt  Native module
│       ├── AlertNotifier.kt, GuardianPrefs.kt, QuickScan.kt
│       └── MainActivity.kt, MainApplication.kt
├── render.yaml                 One-click Render deployment
├── Dockerfile                  Container for any other host
└── README.md
```

Every file starts with a comment block explaining its purpose, and every function has a comment describing what it does, its inputs and its output.

---

## 4. Honest notes

Please read this before presenting results.

**What is machine learning and what is rule-based**

* **Trained ML:** the message classifier is a real Multinomial Naive Bayes model trained by `ml/train.js`. The fusion weights and alert threshold are learned by grid search on a validation split (`ml/optimize-thresholds.js`).
* **Rule-based / expert features:** the NLP signal library (`textFeatures.js`) and the URL feature weights (`urlAnalyzer.js`) are hand-designed from phishing research and tuned by hand. They are explainable by design.
* **Not included:** DistilBERT, SVM, Random Forest, XGBoost and TensorFlow Lite from the original spec. They need Python and much larger dependencies, which conflicts with the "JavaScript stack, minimal dependencies" requirement. The engine is modular, so a Python-trained model can be exported later (for example, logistic regression weights as JSON) and plugged into `engine/index.js`.

**The bundled dataset is small and written by the author of this code.** `ml/data/messages.tsv` (140 messages) and `ml/data/urls.tsv` (80 URLs) are there so everything works out of the box. Because the test set is tiny and similar in style to the training data, **the numbers on the "Model performance" page are optimistic and are not research results.** For your evaluation, train on real datasets (section 10).

**Guesses and things that could not be tested here**

* The backend, dashboard, engine, ML scripts and API tests were run and pass. The dashboard was checked in a real browser.
* The React Native JavaScript was bundled with Metro and compiled with Hermes successfully. **The Android native build (Gradle/Kotlin) and the app on a real phone could not be tested** in the environment where this code was written (no Android SDK). Expect to fix small compile issues the first time you build in Android Studio.
* The Headless JS approach to background analysis is the standard React Native method. On some phones, aggressive battery savers stop background work. To handle that, `QuickScan.kt` shows a basic warning and queues the notification for full analysis when the app next opens.
* Notification content depends on the other app: if WhatsApp or the user hides message previews, there is no text to analyse.
* On Render's free plan the disk is temporary, so the JSON database resets on every deploy or restart (see section 12).

---

## 5. Prerequisites

| Tool | Version | Needed for |
|---|---|---|
| [Node.js](https://nodejs.org) | 22 LTS (≥ 22.11) | everything |
| Git | any | pushing to GitHub |
| [Android Studio](https://developer.android.com/studio) | latest, with Android SDK 36/37, an emulator or a USB-debugging phone | the mobile app |
| JDK | 17 (bundled with Android Studio) | the mobile app |

React Native setup guide (Android, "Linux/Windows/macOS → Android"): <https://reactnative.dev/docs/set-up-your-environment>. Set `ANDROID_HOME` as described there.

---

## 6. Install

```bash
git clone https://github.com/ds255229120-Jency/AI-DIGITAL-SAFETY-GUARDIAN.git
cd AI-DIGITAL-SAFETY-GUARDIAN

# Backend + dashboard
cd backend
npm install
cp .env.example .env        # Windows: copy .env.example .env
cd ..

# Mobile app
cd mobile
npm install
cd ..
```

The engine and the ML scripts need no installation.

---

## 7. Run locally

### 7.1 Backend + dashboard

```bash
cd backend
npm run dev          # restarts automatically when files change
# or: npm start
```

You should see:

```
AI Digital Safety Guardian API listening on http://localhost:4000
Dashboard: http://localhost:4000/   Health: http://localhost:4000/api/health
```

* Open <http://localhost:4000> to use the dashboard (create an account or try **Analyse content** without one).
* To fill it with demo data, run this in a **second terminal** (the server must be running):

  ```bash
  cd backend
  npm run seed:demo        # then sign in with demo@guardian.local / demo12345
  ```

* Run the API tests: `npm test` (uses a temporary database, so it does not touch yours).

### 7.2 Android app

1. Start an Android emulator from Android Studio (Device Manager → ▶), **or** connect a phone with USB debugging on (`adb devices` must list it).
2. Make sure the backend is running (7.1).
3. In one terminal start Metro (the JavaScript bundler):

   ```bash
   cd mobile
   npm start
   ```

4. In another terminal build and install the app:

   ```bash
   cd mobile
   npm run android
   ```

5. The app opens on the welcome screen. Sign in (or create an account) to sync with the dashboard, or choose **Continue without an account**.
6. Follow the **Finish setup** card on the Home tab (section 9), then turn on **Automatic monitoring** and tap **Send a test alert**.

To test detection on an emulator without a SIM, send yourself a message from another app that you enabled, or use **Check** tab. On an emulator you can simulate an SMS: Extended controls (⋯) → Phone → enter a number and message → **Send message**.

---

## 8. How the frontend and backend connect

**All API calls use relative paths starting with `/api/`.**

* **Web dashboard:** served by the same Express server, so it calls `fetch('/api/stats/summary')` directly. The same code works on `http://localhost:4000` and on `https://your-app.onrender.com` with no configuration.
* **Mobile app:** a phone app is not served by a web server, so it needs **one base address**. `mobile/src/api/client.js` joins it to the relative path: `BASE + '/api/threats/sync'`. Only the base changes between environments, never the paths.

Where the base comes from (`mobile/src/config.js`):

```js
const PRODUCTION_API_BASE_URL = 'https://YOUR-BACKEND-NAME.onrender.com'; // set before a release build
const DEVELOPMENT_API_BASE_URL = 'http://10.0.2.2:4000';                  // used by debug builds
```

| Situation | Base address to use |
|---|---|
| Android emulator, backend on your computer | `http://10.0.2.2:4000` (default for debug builds; `10.0.2.2` is the emulator's name for your computer) |
| Real phone over USB | run `adb reverse tcp:4000 tcp:4000`, then use `http://localhost:4000` |
| Real phone on the same Wi-Fi | `http://<your computer's IP>:4000` (find it with `ipconfig` on Windows or `ip addr` / `ifconfig` on Linux and macOS; allow port 4000 in your firewall) |
| Production | `https://<your-service>.onrender.com` |

You can also change the address **inside the app**: Settings → Server → type the address → **Save & test**. It calls `GET /api/health` and shows "Connected ✓" when it works.

Plain `http://` is allowed only in debug builds. Release builds require `https://`, which every hosting platform in section 12 provides.

The backend allows browser requests from other origins only if listed in `CORS_ORIGINS`. The mobile app does not need CORS, and neither does the dashboard because it is served from the same origin.

---

## 9. Turning on notification monitoring (permission flow)

Android protects notification content, so the user must allow it explicitly:

1. **Notification access (to read):** Home → *Finish setup* → **Open settings**. This opens *Settings → Apps → Special app access → Notification access → Safety Guardian*. Switch it on and confirm. Android shows a warning that the app can read notifications. This is expected, and analysis stays on the phone.
2. **Alerts (to show warnings, Android 13+):** tap **Allow**. This requests `POST_NOTIFICATIONS`.
3. **Battery (recommended on Xiaomi, Oppo, Vivo, Realme, Samsung):** **App settings** → Battery → *Unrestricted* / turn off battery optimisation. Without this, some phones stop background analysis.
4. Turn on **Automatic monitoring** on the Home tab.
5. Choose the apps to monitor in **Settings → Apps to monitor** (SMS apps, WhatsApp, e-mail apps, other chat apps).
6. Tap **Send a test alert**. A test warning should appear in the notification shade.

Android 13 and later may block notification access for apps installed from outside the Play Store ("Restricted setting"). If the switch is greyed out, open *Settings → Apps → Safety Guardian → ⋮ (top-right) → Allow restricted settings*, then try again.

What happens next: when an SMS or WhatsApp message arrives, `GuardianNotificationListener` receives the title and text and starts the background analysis. If the risk passes your sensitivity threshold, you get an alert like **"⛔ Critical risk: possible fraud (Messages)"** with the main reason and advice. Tapping it opens the History tab.

---

## 10. Training and evaluating the models

From the repository root:

```bash
node ml/train.js                 # 1. train Naive Bayes on the train split
node ml/optimize-thresholds.js   # 2. tune fusion weights + alert threshold on validation split
node ml/evaluate.js              # 3. test-split metrics -> engine/model/metrics.json
# or, from backend/:  npm run train
```

`evaluate.js` prints a table comparing **each detector alone** with the **combined Adaptive Risk Fusion**. This is the research question of the project. Example output with the bundled sample data:

| Model | Accuracy | Precision | Recall | F1 | FPR | PR-AUC |
|---|---|---|---|---|---|---|
| Rules / NLP signals only | 0.636 | 1.000 | 0.333 | 0.500 | 0.000 | 0.830 |
| Naive Bayes classifier only | 0.705 | 1.000 | 0.458 | 0.629 | 0.000 | 0.793 |
| URL model only | 0.750 | 1.000 | 0.542 | 0.703 | 0.000 | 0.811 |
| **Adaptive Risk Fusion** | **0.955** | **1.000** | **0.917** | **0.957** | **0.000** | **0.994** |

(44 test items. See section 4: these numbers are only a demonstration.)

**Using real datasets**

* **UCI SMS Spam Collection:** download from <https://archive.ics.uci.edu/dataset/228/sms+spam+collection>. The file `SMSSpamCollection` is already in `label<TAB>text` format (`ham` is mapped to `legitimate`):

  ```bash
  node ml/train.js path/to/SMSSpamCollection ml/data/messages.tsv
  node ml/optimize-thresholds.js path/to/SMSSpamCollection ml/data/messages.tsv
  node ml/evaluate.js path/to/SMSSpamCollection ml/data/messages.tsv
  ```

* **Phishing / fraud messages and e-mails:** convert any CSV to `label<TAB>text` lines with labels `legitimate`, `spam` or `fraud`, and pass the files as above.
* **Phishing URLs (LegitPhish, PhishTank, URLhaus, OpenPhish):** append rows to `ml/data/urls.tsv` as `phishing<TAB>url` or `safe<TAB>url`. Domain lists can also go into `backend/data/blocklist.txt` for live threat-intel matching.
* **Battery usage** has to be measured on a phone: `adb shell dumpsys batterystats --reset`, use the phone normally for a few hours with monitoring on, then `adb shell dumpsys batterystats com.digitalsafetyguardian`. Use Android Studio's Profiler for memory.

The trained files in `engine/model/` are used automatically by the backend (restart it) and by the app (rebuild it). Commit them so production uses the same model.

**Optional threat intelligence:** set `GOOGLE_SAFE_BROWSING_KEY` ([get a key](https://developers.google.com/safe-browsing/v4/get-started)) and/or `URLHAUS_AUTH_KEY` ([abuse.ch account](https://auth.abuse.ch/)) in `backend/.env` or in your host's environment. Only URLs are sent to these services, never message text. The Model performance page shows which sources are active.

---

## 11. Push the code to GitHub

If you cloned this repository, it is already connected. After making changes:

```bash
git status                      # see what changed
git add .
git commit -m "Describe your change"
git push
```

Starting from a copy of the files instead (for example, a ZIP download):

```bash
cd AI-DIGITAL-SAFETY-GUARDIAN
git init
git add .
git commit -m "Initial commit: AI Digital Safety Guardian"
git branch -M main
git remote add origin https://github.com/<your-username>/<your-repo>.git
git push -u origin main
```

GitHub asks for a **personal access token** instead of your password: GitHub → Settings → Developer settings → Personal access tokens → Fine-grained token with *Contents: read and write* on the repository. Alternatively, sign in with [GitHub Desktop](https://desktop.github.com) or `gh auth login`.

**Never commit** `backend/.env`, your release keystore (`*.jks` / `*.keystore`), or `backend/data/db.json`. The `.gitignore` already excludes them.

---

## 12. Deploy the backend and dashboard

The backend and dashboard deploy together as **one** web service. The dashboard is then at `https://<service>/` and the API at `https://<service>/api/...`.

### Option A: Render (recommended, free tier available)

1. Push the code to GitHub (section 11).
2. Sign in to <https://render.com> with GitHub.
3. **New → Blueprint**, pick your repository. Render reads `render.yaml`. It sets `rootDir: backend`, `npm install`, `npm start`, the health check `/api/health`, `NODE_ENV=production`, and **generates a random `JWT_SECRET`** for you.
4. Optionally fill in `GOOGLE_SAFE_BROWSING_KEY` / `URLHAUS_AUTH_KEY` when asked, or leave them empty.
5. Click **Apply** and wait for "Live". Your URL looks like `https://digital-safety-guardian.onrender.com`.

Manual setup instead of the Blueprint: **New → Web Service** → repository → Root directory `backend`, Build `npm install --omit=dev`, Start `npm start`, Environment `NODE_ENV=production`, `JWT_SECRET=<64 random hex chars>` (generate with `node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"`).

**Data persistence:** the free plan's file system is temporary, so accounts and history are lost when the service restarts or redeploys, and free services sleep after about 15 minutes idle (the first request then takes up to a minute). For real use, choose a paid instance, add a **Disk** (mount path `/var/data`), and set `DATA_DIR=/var/data`. The commented lines in `render.yaml` show this. For many users, replace `backend/src/db/store.js` with a PostgreSQL implementation: the routes only use its functions.

### Option B: Railway, Fly.io, a VPS or any Docker host

A `Dockerfile` is included (note: it was written but not built in the environment where this code was created):

```bash
docker build -t guardian .
docker run -d -p 4000:4000 \
  -e JWT_SECRET=$(openssl rand -hex 32) \
  -v guardian-data:/data \
  --name guardian guardian
```

On Railway: New Project → Deploy from GitHub repo. It detects the Dockerfile. Add the variable `JWT_SECRET`, add a Volume mounted at `/data`, then use **Settings → Networking → Generate Domain**.

On a plain Linux server without Docker: install Node 22, `cd backend && npm install --omit=dev`, create `.env` with `NODE_ENV=production` and `JWT_SECRET`, run with `pm2 start src/server.js --name guardian` or a systemd service, and put NGINX or Caddy in front for HTTPS.

### Environment variables

| Variable | Required | Default | Meaning |
|---|---|---|---|
| `NODE_ENV` | production: yes | – | `production` turns on HSTS and requires a strong `JWT_SECRET` |
| `JWT_SECRET` | production: yes (≥ 32 chars) | dev value | Signs login tokens. Changing it signs everyone out. |
| `PORT` | no | 4000 | Set automatically by most hosts |
| `DATA_DIR` | no | `./data` | Where `db.json` is stored |
| `TOKEN_TTL_HOURS` | no | 168 | Login lifetime |
| `CORS_ORIGINS` | no | empty | Extra browser origins allowed to call the API (comma separated) |
| `GOOGLE_SAFE_BROWSING_KEY` | no | empty | Enables Google Safe Browsing lookups |
| `URLHAUS_AUTH_KEY` | no | empty | Enables URLhaus lookups |

---

## 13. Build and release the Android app

1. **Point the app at production:** edit `mobile/src/config.js`:

   ```js
   const PRODUCTION_API_BASE_URL = 'https://digital-safety-guardian.onrender.com'; // your URL, no trailing slash
   ```

2. **Create your release signing key** (once; keep it safe and never commit it):

   ```bash
   cd mobile/android/app
   keytool -genkeypair -v -storetype PKCS12 -keystore guardian-upload.keystore \
     -alias guardian -keyalg RSA -keysize 2048 -validity 10000
   ```

3. **Tell Gradle about the key.** Add to `~/.gradle/gradle.properties` (preferred, outside the repo) or to `mobile/android/gradle.properties`:

   ```properties
   GUARDIAN_UPLOAD_STORE_FILE=guardian-upload.keystore
   GUARDIAN_UPLOAD_KEY_ALIAS=guardian
   GUARDIAN_UPLOAD_STORE_PASSWORD=your-store-password
   GUARDIAN_UPLOAD_KEY_PASSWORD=your-key-password
   ```

   Without these, the release build is signed with the debug key. That is fine for testing but not accepted by the Play Store.

4. **Build:**

   ```bash
   cd mobile
   npm run build:apk     # -> android/app/build/outputs/apk/release/app-release.apk
   npm run build:aab     # -> android/app/build/outputs/bundle/release/app-release.aab (Play Store)
   ```

   On Windows, run `cd android && gradlew.bat assembleRelease` instead.

5. **Install on a phone:** `adb install -r android/app/build/outputs/apk/release/app-release.apk`, or copy the APK to the phone and open it (allow "Install unknown apps").

6. **Publish (optional):** Google Play Console → Create app → upload the `.aab` to Internal testing first. Apps that read notifications must provide a clear in-app disclosure and a privacy policy, and must fill in the Data safety form. The Home and Settings screens already explain what is read and that analysis happens on the device.

---

## 14. Verify the deployment

Replace `BASE` with your URL (for example `https://digital-safety-guardian.onrender.com`). Use `http://localhost:4000` to check a local server.

**1. Health check**

```bash
curl BASE/api/health
# {"status":"ok","service":"digital-safety-guardian","engineVersion":"1.0.0",...}
```

**2. Detection works and threat intel is wired**

```bash
curl -X POST BASE/api/analyze -H "Content-Type: application/json" \
  -d '{"channel":"sms","sender":"+919876543210","text":"Your SBI account will be blocked today. Update KYC: http://sbi-kyc-update.xyz/login"}'
# expect "level":"CRITICAL" and a reason "...known malicious / phishing list" (local blocklist)

curl -X POST BASE/api/analyze -H "Content-Type: application/json" \
  -d '{"channel":"sms","text":"See you at lunch tomorrow"}'
# expect "level":"SAFE"
```

**3. Accounts and data**

```bash
curl -X POST BASE/api/auth/register -H "Content-Type: application/json" \
  -d '{"name":"Check User","email":"check@example.com","password":"check12345"}'
# returns {"token":"...","user":{...}}
curl BASE/api/stats/summary -H "Authorization: Bearer <token from above>"
```

Or fill the server with demo data from your computer: `cd backend && node scripts/seed-demo.js BASE`.

**4. Dashboard:** open `BASE/` in a browser, sign in, and check that Overview shows charts, History lists records, Analyse content returns a result, and Model performance shows the metrics table. Check that the browser address bar shows a padlock (HTTPS).

**5. Mobile app ↔ backend:** in the app, open Settings → Server → **Save & test** → expect "Connected ✓". Sign in, tap **Send a test alert** on Home, then analyse a scam text on the Check tab and tap **Save to history**. Within a few seconds (or after **Sync now**), it appears on the dashboard's History page. The Devices & privacy page should list your phone.

**6. Real-time monitoring end to end:** with monitoring on and SMS selected, send the phone an SMS such as *"Your account will be blocked. Update KYC at http://bank-kyc-update.xyz"*. A security alert should appear within a second or two.

**7. Hosting logs:** Render → your service → **Logs** should show `listening on` and no errors. **Events** should show the health check passing.

---

## 15. API reference

All endpoints return JSON. Errors look like `{"error":"message"}` with a 4xx/5xx status. 🔒 = needs `Authorization: Bearer <token>`.

| Method | Path | Body / query | Description |
|---|---|---|---|
| GET | `/api/health` | – | Service status |
| POST | `/api/auth/register` | `{name, email, password}` | Create account → `{token, user}` |
| POST | `/api/auth/login` | `{email, password}` | Sign in → `{token, user}` |
| GET 🔒 | `/api/auth/me` | – | Profile |
| PATCH 🔒 | `/api/auth/me` | `{name?, settings?: {syncEnabled, shareSnippets, retentionDays}}` | Update profile / privacy |
| POST 🔒 | `/api/auth/change-password` | `{currentPassword, newPassword}` | Change password |
| DELETE 🔒 | `/api/auth/me` | – | Delete account + all data |
| GET 🔒 | `/api/devices` | – | List devices |
| POST 🔒 | `/api/devices` | `{deviceId, name, platform, osVersion, appVersion, monitoring}` | Register / update device |
| DELETE 🔒 | `/api/devices/:id` | – | Remove device |
| POST | `/api/analyze` | `{channel, text?, url?, sender?, from?, replyTo?, subject?, attachments?, save?}` | Analyse content (login optional; `save:true` stores threats) |
| GET | `/api/analyze/sources` | – | Active threat-intel sources |
| POST 🔒 | `/api/threats/sync` | `{deviceId, items:[...]}` | Upload detections (max 200, deduplicated by `clientId`) |
| GET 🔒 | `/api/threats` | `?level&category&channel&q&from&to&page&limit` | History list |
| GET 🔒 | `/api/threats/export` | – | Download all history |
| GET 🔒 | `/api/threats/:id` | – | One record |
| PATCH 🔒 | `/api/threats/:id` | `{feedback: confirmed / false_positive / reported / ignored}` | Feedback |
| DELETE 🔒 | `/api/threats/:id` | – | Delete one |
| DELETE 🔒 | `/api/threats` | – | Delete all |
| GET 🔒 | `/api/stats/summary` | `?days=30` | Dashboard statistics |
| GET | `/api/model/metrics` | – | Evaluation results and fusion config |

Rate limits: 30 auth requests per 15 min and 60 analyses per minute per IP.

---

## 16. Analysis result format

`engine.analyze()` (and `POST /api/analyze` → `result`) returns:

```json
{
  "riskScore": 97,
  "risk": 0.968,
  "level": "CRITICAL",
  "category": "phishing",
  "isThreat": true,
  "label": "fraud",
  "reasons": ["The message claims to be from a company or bank but was sent from a personal phone number.", "..."],
  "recommendations": ["Do not enter login or card details from a message link...", "..."],
  "signals": ["kyc", "threat_of_loss", "org_from_personal_number"],
  "components": { "linguistic": 0.93, "classifier": 1, "url": 0.97, "email": 0, "context": 0.6, "contributions": {}, "agreement": 4 },
  "classifier": { "label": "fraud", "probabilities": { "fraud": 1, "legitimate": 0, "spam": 0 } },
  "urls": [{ "url": "http://...", "domain": "sbi-kyc-verify.xyz", "score": 0.97, "label": "malicious", "reasons": ["..."], "features": ["risky_tld", "no_https"] }],
  "latencyMs": 2,
  "engineVersion": "1.0.0",
  "channel": "sms"
}
```

Levels: `SAFE` < `LOW` < `MEDIUM` < `HIGH` < `CRITICAL`, with thresholds in `engine/model/config.json`. Categories: `fraud`, `phishing`, `spam`, `malware`, `safe`.

---

## 17. Troubleshooting

| Problem | Fix |
|---|---|
| App: "Cannot reach the server at http://10.0.2.2:4000" | Backend not running, or you are on a real phone. Use `adb reverse tcp:4000 tcp:4000` + `http://localhost:4000`, or your computer's LAN IP (section 8). |
| App release build cannot reach an `http://` server | Release builds block plain HTTP. Use your `https://` production URL. |
| Notification access switch is greyed out | Android 13+ "restricted setting": App info → ⋮ → Allow restricted settings. |
| No alerts appear | Check: monitoring ON, the app group enabled in Settings, Notification access ON, Alerts allowed, battery set to Unrestricted, and that the sending app shows message previews. Try **Send a test alert**. |
| `Unable to load script` / red screen on the emulator | Metro is not running: `cd mobile && npm start`, then press `r` to reload. |
| Metro cannot find `../../../engine` | Run Metro from the `mobile/` folder. `metro.config.js` adds `../engine` to the watched folders. |
| Gradle / Kotlin build errors | Open `mobile/android` in Android Studio, let it sync, install the SDK versions it asks for, and use JDK 17. Then try `cd mobile/android && ./gradlew clean`. |
| Dashboard login works locally but not on Render | `NODE_ENV=production` requires `JWT_SECRET` (≥ 32 chars). Check the Logs tab. |
| All accounts disappeared on Render | Free plan disk is temporary (section 12). Add a disk and set `DATA_DIR`. |
| `429 Too many requests` | Rate limit. Wait one minute. |

---

## 18. Security and privacy

* **On-device analysis:** notification text is analysed on the phone by the same engine as the server. It is never uploaded by the monitoring pipeline.
* **Data minimisation:** sync sends only risk score, level, category, reasons, link domains, a content hash and a masked sender. The optional snippet is redacted on the phone **and again on the server** (codes, numbers, e-mails and amounts masked).
* **User control:** per-app monitoring switches, sensitivity, sync on/off, snippet on/off, retention period (old records are deleted automatically every day), export, delete history, delete account.
* **Server hardening:** scrypt password hashing, signed expiring tokens, constant-time comparisons, input validation, rate limiting, security headers (CSP, HSTS, X-Frame-Options, nosniff), no stack traces in responses, output escaping in the dashboard, atomic database writes.
* **Threat-intel lookups** send only URLs, with a 3-second timeout and a 1-hour cache.

---

*Built for the project "AI Digital Safety Guardian – Multi-Channel Adaptive Threat Detection with Explainable Risk Assessment".*
