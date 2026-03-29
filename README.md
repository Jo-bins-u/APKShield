# 🚀 APKShield — Advanced Android APK Security Analyzer

APKShield is a **full-stack cybersecurity web application** designed to detect **fake, malicious, and repackaged Android APK files** using a **hybrid analysis approach**.

It combines a **custom-built static analysis engine** with **MobSF (Mobile Security Framework)** to deliver **accurate, explainable, and production-ready security insights**.

---

## 🧠 Key Highlights

* 🔍 **Hybrid Analysis Engine**
  Combines:

  * Custom Python-based APK analyzer
  * MobSF (industry-standard tool)

* ⚖️ **Dual Scan Mode**

  * Run **Model Only** or **Model + MobSF**
  * Compare results for better accuracy

* 📊 **Risk Scoring System (0–100)**

  * 0–19 → SAFE
  * 20–39 → POTENTIALLY RISKY
  * 40–69 → SUSPICIOUS
  * 70–100 → MALICIOUS

* 🔐 **Deep Security Analysis**

  * Permission risk detection
  * Malware pattern scanning
  * Certificate validation
  * Code obfuscation detection
  * Dynamic code loading detection

* 👤 **Authentication System**

  * User login/signup
  * Secure password hashing
  * Session-based authentication

* 🗂️ **Scan History Tracking**

  * Stores previous scans
  * Tracks risk scores & findings
  * User-specific scan logs

* 🛠️ **Admin Controls**

  * Restricted access for admins
  * Platform management features

---

## 🌐 Application Pages

| Page       | Description                          |
| ---------- | ------------------------------------ |
| `/`        | Dashboard with APK upload & scanning |
| `/details` | Detection methodology & scoring      |
| `/about`   | Project overview & mission           |
| `/login`   | User authentication system           |

---

## 🏗️ Tech Stack

**Backend**

* Python (Flask)
* SQLite (Database)
* SQLAlchemy ORM

**Security & Analysis**

* Custom Static Analysis Engine
* MobSF Integration

**Frontend**

* HTML, CSS, JavaScript

**DevOps**

* Docker
* Docker Compose

---

## 📁 Project Structure

```
apkshield/
│
├── app.py
├── apk_analyzer.py
├── config.py
├── requirements.txt
├── Dockerfile
├── docker-compose.yml
├── test_scanner.py
│
├── templates/
├── static/
├── uploads/
│
└── README.md
```

---

## ⚙️ Setup Instructions

### 🔹 Option 1: Local Setup

#### 1. Clone Repository

```bash
git clone https://github.com/your-username/apkshield.git
cd apkshield
```

#### 2. Install Dependencies

```bash
pip install -r requirements.txt
```

#### 3. Set Environment Variable

```bash
export MOBSF_API_KEY=your_api_key_here
```

#### 4. Start MobSF

```bash
docker run -it --rm -p 8000:8000 opensecurity/mobile-security-framework-mobsf:latest
```

#### 5. Run Application

```bash
python app.py
```

#### 6. Open in Browser

```
http://127.0.0.1:5000
```

---

### 🔹 Option 2: Docker Setup (Recommended)

```bash
docker-compose up --build
```

---

## 📖 How It Works

1. Upload an APK file
2. APKShield performs:

   * Manifest analysis
   * Permission inspection
   * Code pattern scanning
   * Certificate verification
3. (Optional) MobSF scan is triggered
4. Results are:

   * Compared
   * Scored
   * Stored in database
5. User receives:

   * Risk score
   * Verdict
   * Detailed findings

---

## 📊 Example Output

```
Risk Score: 72/100
Verdict: FAKE/MALICIOUS

Findings:
- Dangerous permissions detected
- SMS access + Internet (data exfiltration risk)
- Dynamic code loading detected
- Suspicious network endpoints
```

---

## 🔒 Security Features

* File type validation (.apk only)
* Upload size limits
* Secure password hashing
* API key protection via environment variables
* Safe file handling

---

## 🧪 Testing

Run test script:

```bash
python test_scanner.py sample.apk
```

---

## 📸 Screenshots

> Add your screenshots here for better presentation

```
screenshots/
├── home.png
├── scan-result.png
├── dashboard.png
```

---

## 🚀 Future Enhancements

* [ ] Machine Learning-based malware classification
* [ ] Cloud deployment (AWS / GCP)
* [ ] Real-time threat intelligence integration
* [ ] REST API for external usage
* [ ] PDF report generation

---

## 🤝 Contributing

Contributions are welcome!
Feel free to fork the repo and submit pull requests.

---

## 📄 License

For educational and research purposes only.

---

## 👨‍💻 Author

**Joyal Binsu**
BTech CSE (AI & ML)

---

## ⭐ Final Note

APKShield is built as a **real-world cybersecurity solution**, combining:

* Software Engineering
* Cybersecurity
* System Design

If you found this useful, consider giving it a ⭐ on GitHub!

---
