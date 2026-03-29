# APKShield Multi-Page Website - Quick Guide

## 🎨 What's New in the Multi-Page Version

Your APKShield application now features a professional multi-page website with:

### ✅ Four Complete Pages

1. **Dashboard (/)** - Main scanning interface
2. **Details (/details)** - Detection methodology & technology
3. **About Us (/about)** - Project information & mission
4. **Login/Signup (/login)** - User authentication interface

### ✅ Professional Features

- **Responsive Navigation Bar** with active page indicators
- **Mobile-Friendly Design** with hamburger menu
- **Consistent Styling** across all pages
- **Smooth Animations** and transitions
- **Modern UI/UX** with gradient backgrounds

## 🚀 Running the Multi-Page Application

### Step 1: Start MobSF
```bash
docker run -it --rm -p 8000:8000 opensecurity/mobile-security-framework-mobsf:latest
```

### Step 2: Update API Key
Edit `app.py` and add your MobSF API key from http://127.0.0.1:8000

### Step 3: Run Flask App
```bash
python app.py
```

### Step 4: Access Pages
- Dashboard: http://127.0.0.1:5000/
- Details: http://127.0.0.1:5000/details
- About: http://127.0.0.1:5000/about
- Login: http://127.0.0.1:5000/login

## 📱 Navigation

The navigation bar appears on all pages with:
- Logo (links to home)
- Dashboard link
- Details link  
- About Us link
- Login/Signup button

**Mobile**: Click the hamburger menu (☰) to show/hide navigation

## 🎨 Customization Tips

### Change Color Scheme
Edit `static/css/style.css` and modify the CSS variables:
```css
:root {
    --primary-color: #2196f3;    /* Change to your color */
    --secondary-color: #1976d2;
    /* ... other colors */
}
```

### Add Your Logo
1. Add logo image to `static/img/`
2. Update navbar in each template:
```html
<a href="/" class="logo">
    <img src="/static/img/your-logo.png" alt="Logo">
    APKShield
</a>
```

### Modify Page Content
- **index.html** - Change statistics, features, or upload instructions
- **details.html** - Update detection methods or risk scores
- **about.html** - Edit mission statement or timeline
- **login.html** - Customize forms or benefits

## 🔧 File Organization

```
Your Project/
│
├── app.py                  # Routes for all pages
├── config.py              # Settings
├── requirements.txt       # Dependencies
│
├── templates/             # HTML Pages
│   ├── index.html        # Dashboard
│   ├── details.html      # Details page
│   ├── about.html        # About page
│   └── login.html        # Login page
│
└── static/               # Assets
    ├── css/
    │   └── style.css     # Global styles
    ├── js/
    │   └── main.js       # Scanner & navigation
    └── img/              # Images (add yours here)
```

## 💡 Key Features of Each Page

### Dashboard (index.html)
- **How It Works** section with 3 cards
- **Drag & Drop Upload** area
- **Live Scanner** with results display
- **Statistics** section (4 stat cards)
- **Footer** with links

### Details (details.html)
- **8 Detection Methods** with risk scores
- **Risk Scoring System** breakdown
- **Technology Stack** showcase
- **Key Features** list
- **Call to Action** section

### About (about.html)
- **Mission Statement** hero section
- **6 Core Values** cards
- **Impact Statistics** (4 metrics)
- **Timeline** with 5 milestones
- **Research Info** section

### Login (login.html)
- **Tab-based Forms** (Login/Signup)
- **Social Login** options
- **Form Validation**
- **6 Benefits Cards**
- **Success Messages**

## 🎯 Testing Your Pages

### Desktop Testing
1. Open http://127.0.0.1:5000
2. Click through all navigation links
3. Test the scanner on Dashboard
4. Verify all content loads

### Mobile Testing
1. Open DevTools (F12)
2. Toggle device toolbar
3. Test on different screen sizes
4. Check hamburger menu works
5. Verify all pages are responsive

## ⚠️ Common Issues & Solutions

### Navigation Links Not Working
**Problem**: Clicking nav links doesn't navigate
**Solution**: Check Flask routes in `app.py` are correctly defined

### Styles Not Loading
**Problem**: Pages look unstyled
**Solution**: 
- Verify `static/css/style.css` exists
- Check Flask is serving static files
- Clear browser cache (Ctrl+F5)

### JavaScript Not Working
**Problem**: Scanner or mobile menu broken
**Solution**:
- Check `static/js/main.js` exists
- Look for errors in browser console (F12)
- Verify script tag in HTML templates

### Mobile Menu Not Toggling
**Problem**: Hamburger menu doesn't work
**Solution**:
- Ensure `menuToggle` element has correct ID
- Check JavaScript is loaded
- Verify event listeners are attached

## 📝 Customization Checklist

- [ ] Update API key in `app.py`
- [ ] Change color scheme in `style.css`
- [ ] Add your logo image
- [ ] Customize statistics on Dashboard
- [ ] Update timeline dates in About page
- [ ] Modify mission statement
- [ ] Change contact information in footer
- [ ] Test all pages on desktop
- [ ] Test all pages on mobile
- [ ] Verify scanner functionality

## 🚀 Deployment Tips

### For Production:
1. **Set DEBUG to False** in `app.py`
2. **Use production WSGI server** (gunicorn, waitress)
3. **Add HTTPS** for security
4. **Configure proper error pages**
5. **Enable CORS** if needed for API
6. **Set up database** for user auth
7. **Add rate limiting** for scanner

### Example with Gunicorn:
```bash
pip install gunicorn
gunicorn -w 4 -b 0.0.0.0:5000 app:app
```

## 🎨 Design Elements Used

- **Color Palette**: Blue gradient theme
- **Typography**: Segoe UI, system fonts
- **Icons**: Emoji for visual elements
- **Layout**: CSS Grid & Flexbox
- **Effects**: Hover animations, smooth scrolling
- **Responsiveness**: Mobile-first approach

## 📚 Next Steps

1. **Add Backend Authentication**
   - Implement user registration
   - Add login functionality
   - Create user sessions

2. **Database Integration**
   - Store scan history
   - Save user data
   - Track analytics

3. **Enhanced Features**
   - Export reports as PDF
   - Email notifications
   - API documentation page
   - Dark mode toggle

4. **Security Improvements**
   - CSRF protection
   - Rate limiting
   - Input sanitization
   - Secure file handling

## 🆘 Need Help?

- Check `DOCUMENTATION.md` for technical details
- Review `README.md` for scanner info
- Look at individual HTML files for page structure
- Inspect `main.js` for JavaScript functionality

---

**Congratulations! 🎉**

You now have a fully functional multi-page APK security scanner website. 
Start scanning APKs and customize the design to match your branding!

**Happy Scanning! 🛡️**
