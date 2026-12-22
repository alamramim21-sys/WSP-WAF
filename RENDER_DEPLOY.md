# Render deploy (this zip structure)

Root already has:
- waf/
- config/
- requirements.txt

## GitHub
1. New repo (empty)
2. Upload ALL contents of this extracted folder (so GitHub shows folders waf and config)
3. Or Termux:
   unzip WSP_PRIME_v5_RENDER_READY.zip -d wsp && cd wsp
   git init && git add . && git commit -m "WSP PRIME v5"
   git remote add origin https://github.com/USER/REPO.git
   git push -u origin main

## Render Web Service
- Build: pip install -r requirements.txt
- Start: uvicorn waf.main:app --host 0.0.0.0 --port $PORT
- Env: MODE=shadow

Do NOT flatten files — keep waf/ and config/ as folders.
