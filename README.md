# 🛡️ ScamShield

### Instant AI-Powered Scam & Phishing Analyzer

**Detect fraud before you click.** Paste a suspicious SMS, WhatsApp forward, or email and let ScamShield analyze potential threats, explain suspicious patterns, and recommend safer next steps.

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
![HTML5](https://img.shields.io/badge/HTML5-E34F26?logo=html5&logoColor=white)
![CSS3](https://img.shields.io/badge/CSS3-1572B6?logo=css3&logoColor=white)
![JavaScript](https://img.shields.io/badge/JavaScript-F7DF1E?logo=javascript&logoColor=black)
![Hackathon Project](https://img.shields.io/badge/Build-Hackathon%202026-success)

---

## 🚨 The Problem

Online scams are becoming increasingly convincing. People receive fraudulent bank alerts, fake delivery notifications, suspicious job offers, phishing links, and urgent WhatsApp messages every day.

Many users struggle to identify manipulation tactics before sharing sensitive information or clicking malicious links.

**ScamShield provides a second opinion before you act.**

---

## ✨ Key Features

- **⚡ Instant Message Analysis:** Paste suspicious SMS messages, emails, and WhatsApp forwards for analysis.
- **🛡️ Hybrid Detection Engine:** Combines local rule-based detection with Google Gemini AI.
- **🎯 Risk Scoring:** Displays an understandable risk score and threat classification.
- **🔍 Red-Flag Detection:** Identifies suspicious URLs, artificial urgency, impersonation, credential requests, and financial manipulation patterns.
- **🗣️ Plain-Language Explanations:** Explains why a message may be suspicious.
- **🧭 Actionable Safety Recommendations:** Provides practical next steps to help users avoid potential scams.
- **🔒 Private Mode:** Analyze messages locally without sending them to the AI service.
- **🤖 AI-Assisted Mode:** Uses Google Gemini for additional analysis, activated with explicit user consent.

---

## ⚙️ How It Works

1. The user pastes a suspicious message.
2. The local detection engine analyzes the message for known scam patterns.
3. If the user enables AI-Assisted Mode and grants consent, the message is sent to the backend for Gemini analysis.
4. The backend validates the AI response and reconciles it with local detection results.
5. ScamShield presents the risk assessment, suspicious indicators, and recommended actions.

### Detection Architecture

```text
       Suspicious Message
               |
               v
      Local Detection Engine
               |
               v
       Local Risk Assessment
               |
        AI Consent Granted?
          /          \
        No            Yes
        |              |
        |        Express Backend
        |              |
        |          Gemini API
        |              |
        |       Response Validation
        |              |
        +-------> Reconciliation
                       |
                       v
             Final Risk Assessment
                       |
                       v
             Safety Recommendations
```

---

## 🧰 Technology Stack

- HTML5
- CSS3
- JavaScript
- Node.js
- Express.js
- Google Gemini API (`gemini-2.5-flash`)
- Vercel

---

## 🔐 Privacy & Security

- Private Mode supports local message analysis without AI transmission.
- AI-Assisted Mode requires explicit user consent.
- Gemini API credentials are stored on the backend using environment variables.
- Backend input validation and rate limiting help protect the API.
- AI results are validated before being used in the final assessment.

---

## 🚀 Live Demo

**Try ScamShield:** https://scam-shield-six-rho.vercel.app/

## 💻 Source Code

**GitHub:** https://github.com/neev1107/ScamShield

---

## 📜 License

This project is licensed under the MIT License. See [LICENSE](LICENSE) for details.
