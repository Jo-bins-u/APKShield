# Fixing "Failed to Upload to MobSF" Error

## 🔍 Quick Diagnosis

### Step 1: Test MobSF Connection

**Open your browser and test these URLs:**

1. **MobSF Web Interface:**
   ```
   http://127.0.0.1:8000
   ```
   - ✅ Should load MobSF dashboard
   - ❌ If error: MobSF is not running

2. **APKShield Health Check:**
   ```
   http://127.0.0.1:5000/health
   ```
   - ✅ Should show: `"mobsf_web": "connected"`
   - ❌ If error: Connection problem

---

## 🔧 Common Fixes

### **Solution 1: MobSF Not Running**

**Symptoms:**
- Can't access http://127.0.0.1:8000
- Health check shows "disconnected"

**Fix:**
```bash
# Start MobSF
docker run -it --rm -p 8000:8000 opensecurity/mobile-security-framework-mobsf:latest

# Wait until you see:
# "Starting development server at http://0.0.0.0:8000/"
```

**Keep this terminal open** while using APKShield!

---

### **Solution 2: Wrong API Key**

**Symptoms:**
- MobSF loads fine
- Upload still fails
- Terminal shows "401" or "403" error

**Fix:**
1. Go to http://127.0.0.1:8000
2. Click **"API Docs"** or **"REST API"**
3. Copy your API key
4. Open `app.py` in a text editor
5. Find line 15:
   ```python
   API_KEY = "your-old-key-here"
   ```
6. Replace with your actual key:
   ```python
   API_KEY = "abc123youractualkey456"
   ```
7. Save and restart Flask (Ctrl+C, then `python app.py`)

---

### **Solution 3: Port Conflict**

**Symptoms:**
- MobSF seems to be running
- But can't connect from APKShield

**Fix:**

Check if MobSF is actually on port 8000:
```bash
# Windows
netstat -ano | findstr :8000

# Mac/Linux
lsof -i :8000
```

If nothing shows up, MobSF isn't running on port 8000.

**Restart MobSF properly:**
```bash
# Stop any existing MobSF containers
docker stop $(docker ps -q --filter ancestor=opensecurity/mobile-security-framework-mobsf)

# Start fresh
docker run -it --rm -p 8000:8000 opensecurity/mobile-security-framework-mobsf:latest
```

---

### **Solution 4: File Too Large**

**Symptoms:**
- Small APKs work
- Large APKs fail
- Terminal shows timeout or memory error

**Fix:**

Edit `app.py` line 8:
```python
app.config['MAX_CONTENT_LENGTH'] = 200 * 1024 * 1024  # Increase to 200MB
```

Restart Flask after changing.

---

### **Solution 5: File Stream Already Read**

**Symptoms:**
- First upload fails
- Second upload works
- Weird "empty file" errors

**Fix:**

Replace the upload section in `app.py` with this:

```python
# Upload to MobSF - Read file into memory first
apk_content = apk.read()
apk.seek(0)  # Reset for any future reads

files = {"file": (apk.filename, apk_content, 'application/vnd.android.package-archive')}

upload_response = requests.post(
    f"{MOBSF_URL}/upload",
    files=files,
    headers=HEADERS,
    timeout=60
)
```

---

### **Solution 6: Docker Desktop Not Running**

**Symptoms:**
- Docker commands fail
- "Cannot connect to Docker daemon"

**Fix:**

**Windows/Mac:**
1. Open Docker Desktop application
2. Wait until it says "Docker is running"
3. Try MobSF again

**Linux:**
```bash
sudo systemctl start docker
sudo systemctl status docker
```

---

## 🧪 Detailed Debugging Steps

### Step 1: Check Terminal Output

After updating `app.py`, your terminal will show:

```
Attempting to upload: your-app.apk
MobSF URL: http://127.0.0.1:8000/api/v1/upload
Upload Response Status: 200
Upload Response Body: {"hash": "abc123...", "scan_type": "apk"}
```

**Look for:**
- ❌ **Status 401/403**: Wrong API key
- ❌ **Status 500**: MobSF error
- ❌ **Status 0**: Connection failed
- ❌ **Timeout error**: MobSF is slow or stuck
- ✅ **Status 200**: Upload successful!

### Step 2: Test Manual Upload

Test if MobSF itself is working:

1. Go to http://127.0.0.1:8000
2. Upload your APK directly through MobSF web interface
3. If this fails too → MobSF has an issue
4. If this works → APKShield integration has an issue

### Step 3: Check File Format

Make sure your file:
- ✅ Is actually an APK (ends with `.apk`)
- ✅ Is not corrupted
- ✅ Is under 100MB (or your limit)
- ✅ Is not password protected or encrypted

### Step 4: View Full Error

With updated `app.py`, check your Flask terminal for:

```
Upload Response Status: 400
Upload Response Body: {"error": "Detailed error message here"}
```

**Common errors:**
- `"Invalid file"` → File is corrupted or not an APK
- `"File too large"` → Increase size limit
- `"Invalid API key"` → Check your API key
- `"Scan in progress"` → Wait for previous scan to finish

---

## 🎯 Step-by-Step Testing

### Test 1: Verify MobSF is Alive

```bash
curl http://127.0.0.1:8000
```

Should return HTML. If error → MobSF not running.

### Test 2: Test API Endpoint

```bash
curl -X POST http://127.0.0.1:8000/api/v1/upload \
  -H "Authorization: YOUR_API_KEY"
```

Should return error about missing file (that's ok, means API works).

### Test 3: Test with Real File

```bash
curl -X POST http://127.0.0.1:8000/api/v1/upload \
  -H "Authorization: YOUR_API_KEY" \
  -F "file=@/path/to/your/app.apk"
```

Should return JSON with hash. If not → API key or file issue.

---

## 📋 Checklist

Go through this checklist:

- [ ] Docker Desktop is running
- [ ] MobSF container is running
- [ ] Can access http://127.0.0.1:8000 in browser
- [ ] Have correct API key from MobSF
- [ ] API key is updated in `app.py`
- [ ] Flask is restarted after changes
- [ ] APK file is valid (not corrupted)
- [ ] APK file is under size limit
- [ ] Health check endpoint shows "connected"
- [ ] Terminal shows detailed error messages

---

## 💡 Pro Tips

1. **Keep MobSF terminal visible** while testing
2. **Keep Flask terminal visible** to see error details
3. **Test with small APK first** (under 5MB)
4. **Use health check** before each upload attempt
5. **Check both terminals** for error messages

---

## 🔄 Complete Fresh Start

If nothing works, try a complete restart:

```bash
# 1. Stop everything
# Press Ctrl+C in MobSF terminal
# Press Ctrl+C in Flask terminal

# 2. Kill any Docker containers
docker ps -q | xargs docker stop

# 3. Start MobSF fresh
docker run -it --rm -p 8000:8000 opensecurity/mobile-security-framework-mobsf:latest

# 4. Wait for MobSF to fully start (30-60 seconds)

# 5. Get new API key from http://127.0.0.1:8000

# 6. Update app.py with new key

# 7. Start Flask
python app.py

# 8. Test health check
# Open: http://127.0.0.1:5000/health

# 9. Try upload again
```

---

## 📸 What to Share for Help

If still having issues, share:

1. **Flask terminal output** when uploading
2. **MobSF terminal output** at same time
3. **Health check response** from browser
4. **Screenshot** of error message
5. **APK file size** you're trying to upload

This will help identify the exact issue!

---

## ✅ Success Indicators

You'll know it's working when:

- Health check shows all green
- Terminal shows "Upload Response Status: 200"
- Terminal shows "MobSF Security Score: XX/100"
- Web page shows scan results

Good luck! 🚀
