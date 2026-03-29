# APKShield - Multi-Page Security Scanner

A comprehensive multi-page web application for detecting fake, malicious, and repackaged Android APK files using Mobile Security Framework (MobSF).

## 🌐 Pages Overview

### 1. **Dashboard (Home)** - `/`
- Main scanning interface with drag-and-drop upload
- Real-time scan results and risk assessment
- "How It Works" section
- Statistics showcase
- Complete APK analysis workflow

### 2. **Details** - `/details`
- Comprehensive explanation of detection methods
- Risk scoring breakdown
- Technology stack information
- Security analysis features
- Detection criteria and thresholds

### 3. **About Us** - `/about`
- Mission and vision statement
- Core values and principles
- Project timeline and journey
- Impact statistics
- Research & development focus

### 4. **Login/Signup** - `/login`
- User authentication interface
- Tab-based login/signup forms
- Social login options (Google, GitHub)
- Account benefits showcase
- Responsive form validation

## ✨ Key Features

### Professional Multi-Page Design
- **Consistent Navigation**: Sticky navbar across all pages with active state indicators
- **Responsive Layout**: Mobile-friendly design that works on all devices
- **Smooth Transitions**: Page animations and hover effects
- **Modern UI**: Clean, gradient-based color scheme with professional styling

### Enhanced Scanner Features
- **Drag & Drop Upload**: Easy APK file upload
- **Real-time Progress**: Loading indicators during scan
- **Detailed Reports**: Comprehensive security analysis results
- **Risk Scoring**: Clear 0-100 risk assessment
- **Security Findings**: Itemized threat detection
- **Permission Analysis**: Detailed permission breakdown

### User Experience
- **Smooth Scrolling**: Auto-scroll to results
- **Error Handling**: Clear error messages
- **Mobile Menu**: Hamburger menu for mobile devices
- **Fast Navigation**: Quick access to all pages
- **Visual Feedback**: Interactive elements with hover states

## 📁 Project Structure

```
apkshield/
├── app.py                      # Flask application with routes
├── config.py                   # Configuration settings
├── requirements.txt            # Python dependencies
├── templates/                  # HTML templates
│   ├── index.html             # Dashboard/Scanner page
│   ├── details.html           # Detection details page
│   ├── about.html             # About us page
│   └── login.html             # Login/Signup page
├── static/                    # Static assets
│   ├── css/
│   │   └── style.css         # Global styles
│   ├── js/
│   │   └── main.js           # Scanner & navigation JS
│   └── img/                  # Images (optional)
├── uploads/                   # Temporary APK uploads
└── README.md                  # This file
```

## 🚀 Quick Start

### Prerequisites
- Python 3.8+
- Docker (for MobSF)
- Modern web browser

### Installation

1. **Start MobSF**
```bash
docker run -it --rm -p 8000:8000 opensecurity/mobile-security-framework-mobsf:latest
```

2. **Get MobSF API Key**
- Open http://127.0.0.1:8000
- Navigate to API Docs
- Copy your API key
- Update `API_KEY` in `app.py`

3. **Install Dependencies**
```bash
pip install -r requirements.txt
```

4. **Run the Application**
```bash
python app.py
```

5. **Access the Application**
- Open http://127.0.0.1:5000 in your browser
- Navigate between pages using the top navigation

## 📖 Usage Guide

### Scanning an APK

1. **Navigate to Dashboard** (home page)
2. **Upload APK** by:
   - Dragging and dropping into the upload area
   - Clicking to browse and select file
3. **Click "Scan APK"** button
4. **Wait for analysis** (typically 1-5 minutes)
5. **Review results**:
   - Risk score (0-100)
   - Verdict (SAFE, RISKY, SUSPICIOUS, MALICIOUS)
   - Security findings
   - APK details
   - Dangerous permissions

### Understanding Results

**Risk Scores:**
- **0-19**: SAFE - No significant threats
- **20-39**: POTENTIALLY RISKY - Review before installing
- **40-69**: SUSPICIOUS - Multiple red flags
- **70-100**: FAKE/MALICIOUS - Do not install

### Exploring Features

- **Details Page**: Learn about detection methods and technology
- **About Page**: Understand the project mission and values
- **Login Page**: Create account for additional features (demo)

## 🎨 Customization

### Changing Colors

Edit `static/css/style.css`:

```css
:root {
    --primary-color: #2196f3;    /* Main blue */
    --secondary-color: #1976d2;  /* Dark blue */
    --accent-color: #03a9f4;     /* Light blue */
    --danger-color: #f44336;     /* Red */
    --warning-color: #ff9800;    /* Orange */
    --success-color: #4caf50;    /* Green */
}
```

### Adding New Pages

1. Create HTML file in `templates/`
2. Add route in `app.py`:
```python
@app.route("/newpage")
def newpage():
    return render_template("newpage.html")
```
3. Add navigation link in all templates

### Modifying Detection Logic

Edit the `analyze_apk()` function in `app.py` to:
- Add new detection rules
- Adjust risk scores
- Customize verdicts

## 🔧 Configuration

### MobSF Settings
```python
MOBSF_URL = "http://127.0.0.1:8000/api/v1"
API_KEY = "your-api-key-here"
```

### Flask Settings
```python
FLASK_HOST = "0.0.0.0"
FLASK_PORT = 5000
FLASK_DEBUG = True
MAX_UPLOAD_SIZE_MB = 100
```

## 📱 Mobile Responsiveness

The application is fully responsive:
- **Desktop**: Full navigation menu, multi-column layouts
- **Tablet**: Adaptive grid layouts
- **Mobile**: Hamburger menu, single-column layouts, touch-friendly

Test on different devices by resizing your browser or using device emulation.

## 🔒 Security Features

- **File Type Validation**: Only .apk files accepted
- **Size Limits**: 100MB maximum file size
- **Secure Upload**: Temporary file handling
- **API Authentication**: MobSF API key required
- **Error Handling**: Graceful error messages

## 🐛 Troubleshooting

### "Cannot connect to MobSF"
**Solution**: Ensure MobSF Docker container is running
```bash
docker ps | grep mobsf
```

### Navigation not working
**Solution**: Check browser console for JavaScript errors. Ensure `main.js` is loaded.

### Styles not loading
**Solution**: Verify Flask is serving static files correctly. Check browser network tab.

### Mobile menu not toggling
**Solution**: Ensure JavaScript is enabled and `menuToggle` element exists.

## 🎯 Future Enhancements

- [ ] User authentication backend
- [ ] Scan history dashboard
- [ ] API documentation page
- [ ] Dark mode toggle
- [ ] Multi-language support
- [ ] Batch scanning
- [ ] Export reports (PDF)
- [ ] Email notifications
- [ ] Real-time threat feed

## 📊 Page-Specific Features

### Dashboard
- Live scanning interface
- Animated statistics
- Responsive upload area
- Detailed results display

### Details
- 8 detection methods explained
- Risk scoring breakdown
- Technology stack showcase
- Interactive cards with hover effects

### About
- Timeline with milestones
- Core values grid
- Impact statistics
- Mission statement

### Login
- Tab-based authentication
- Form validation
- Social login options
- Benefits showcase

## 🤝 Contributing

Contributions welcome! Areas for improvement:
- Additional page designs
- Enhanced animations
- More detection rules
- Backend authentication
- Database integration

## 📄 License

Educational and research purposes only. See LICENSE file.

## 🔗 Resources

- [MobSF Documentation](https://github.com/MobSF/Mobile-Security-Framework-MobSF)
- [Flask Documentation](https://flask.palletsprojects.com/)
- [CSS Grid Guide](https://css-tricks.com/snippets/css/complete-guide-grid/)

## 📧 Support

For questions or issues:
- Check the troubleshooting section
- Review the DOCUMENTATION.md file
- Submit issues on GitHub

---

**Built with ❤️ for Cybersecurity Research**

*APKShield - Your first line of defense against fake Android applications*
