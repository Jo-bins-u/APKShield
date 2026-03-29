# Debugging APKShield Score Issues

## 🔍 Understanding the Problem

If APKShield shows 0/100 when MobSF shows 36/100, it means:
1. The MobSF response structure is different than expected
2. We're not reading the right fields from MobSF's JSON response
3. Our risk calculation logic needs adjustment

## ✅ Updated Fix

I've updated the `analyze_apk()` function to:
1. **Use MobSF's built-in security score** as the base
2. **Handle multiple response formats** (MobSF versions differ)
3. **Add debugging output** to see what data we're getting
4. **Check alternative field names** that MobSF might use

## 🧪 How to Test the Fix

### Step 1: Stop and Restart Flask

1. Stop your Flask app (Ctrl+C)
2. Replace your `app.py` with the updated version
3. Restart: `python app.py`

### Step 2: Test with an APK

1. Upload an APK through APKShield
2. **Look at your terminal** where Flask is running
3. You should see debug output like:

```
============================================================
MobSF Report Keys: ['package_name', 'app_name', 'security_score', 'permissions', ...]
============================================================
MobSF Security Score: 64/100
Converted to Risk Score: 36/100
Final Risk Score: 36/100
Findings Count: 3
============================================================
```

### Step 3: View Raw MobSF Data (Debug Endpoint)

After scanning, the response includes a `scan_hash`. Use it to see raw data:

1. Open your browser
2. Go to: `http://127.0.0.1:5000/debug-report/YOUR_SCAN_HASH`
3. Replace `YOUR_SCAN_HASH` with the actual hash from your scan
4. This shows you EXACTLY what MobSF is returning

**Example:**
```
http://127.0.0.1:5000/debug-report/abc123def456
```

## 🎯 How the New Scoring Works

### Original Problem:
```python
# Old way - only looked at specific fields
if dangerous_permissions > 10:
    risk_score += 30
```

### New Solution:
```python
# New way - uses MobSF's built-in score as base
mobsf_score = report.get("security_score", 0)  # e.g., 64/100
base_risk = 100 - mobsf_score  # Convert to risk: 36/100
risk_score += base_risk

# Then add additional checks
if dangerous_permissions > 10:
    risk_score += 20  # Additional risk
```

### Score Conversion:
- **MobSF Security Score**: 0 (worst) to 100 (best)
- **APKShield Risk Score**: 0 (safe) to 100 (dangerous)
- **Conversion**: Risk = 100 - Security

**Example:**
- MobSF shows: 64/100 (security)
- APKShield shows: 36/100 (risk) ✓ Correct!

## 🔧 What Changed in the Code

### 1. Added MobSF Score Reading
```python
mobsf_score = report.get("security_score", 0)
if mobsf_score:
    base_risk = 100 - int(mobsf_score)
    risk_score += base_risk
```

### 2. Better Permission Handling
```python
# Handle both dict and list formats
if isinstance(permissions, dict):
    dangerous_perms = permissions.get("dangerous", [])
elif isinstance(permissions, list):
    dangerous_perms = permissions
```

### 3. Multiple Field Names
```python
# Check alternative field names
pkg_name = report.get("package_name", "") or report.get("packagename", "")
app_name = report.get("app_name", "") or report.get("title", "")
```

### 4. Debug Output
```python
print("MobSF Report Keys:", list(report.keys()))
print(f"MobSF Security Score: {mobsf_score}/100")
print(f"Final Risk Score: {risk_score}/100")
```

## 📊 Expected Output Examples

### Example 1: Clean App
```
MobSF Security Score: 85/100
Converted to Risk Score: 15/100
Additional findings: +5 (minor issues)
Final Risk Score: 20/100
Verdict: POTENTIALLY RISKY
```

### Example 2: Suspicious App
```
MobSF Security Score: 45/100
Converted to Risk Score: 55/100
Additional findings: +15 (permissions, trackers)
Final Risk Score: 70/100
Verdict: FAKE/MALICIOUS
```

### Example 3: Malicious App
```
MobSF Security Score: 20/100
Converted to Risk Score: 80/100
Additional findings: +20 (malware signatures)
Final Risk Score: 100/100
Verdict: FAKE/MALICIOUS
```

## 🐛 Troubleshooting

### Still showing 0/100?

**Check Terminal Output:**
Look for these debug lines:
```
MobSF Security Score: 64/100
```

**If you see "0/100" or no score:**
1. MobSF might not be returning the security_score field
2. The field might have a different name
3. Your MobSF version might be different

**Solution:** Use the debug endpoint to see raw data:
```
http://127.0.0.1:5000/debug-report/YOUR_HASH
```

### Scores still don't match?

**Remember:** APKShield adds extra checks, so scores won't be exactly the same:

- **MobSF**: 64/100 (security score)
- **APKShield**: Could be 36-50/100 (includes extra analysis)

This is normal and expected!

### Terminal shows no debug output?

Make sure you:
1. Replaced the old `app.py` with the new version
2. Restarted Flask (Ctrl+C and `python app.py` again)
3. Uploaded a NEW file (not using cached results)

## 📝 Manual Comparison Test

### Test Both Systems:

1. **Upload to MobSF directly:**
   - Go to http://127.0.0.1:8000
   - Upload your APK
   - Note the security score (e.g., 64/100)

2. **Upload to APKShield:**
   - Go to http://127.0.0.1:5000
   - Upload the same APK
   - Check terminal for debug output
   - Note the risk score

3. **Compare:**
   - If MobSF shows 64/100 security
   - APKShield should show ~36-45/100 risk
   - (Base 36 + additional checks)

## 🎓 Understanding Score Differences

**Why APKShield might show higher risk than expected:**

1. **Extra Checks**: APKShield adds fake app detection
2. **Risk vs Security**: Different measurement scales
3. **Additional Analysis**: Package names, certificates, etc.

**This is by design!** APKShield is meant to be more strict about fake apps.

## ✅ Success Checklist

- [ ] Updated `app.py` with new code
- [ ] Restarted Flask application
- [ ] Can see debug output in terminal
- [ ] Scores now match MobSF (inverted)
- [ ] Can access debug endpoint
- [ ] Understand score conversion

## 💡 Pro Tips

1. **Always check terminal output** when debugging scores
2. **Use the debug endpoint** to see raw MobSF data
3. **Compare multiple APKs** to verify consistency
4. **Keep terminal visible** when testing

## 📞 If Still Having Issues

Share with me:
1. **Terminal output** when scanning
2. **MobSF score** from direct upload
3. **APKShield score** from the web interface
4. **Debug endpoint output** (the raw JSON)

This will help identify exactly what's wrong!

---

**The fix has been applied! Try scanning an APK now and check your terminal for debug output.**
