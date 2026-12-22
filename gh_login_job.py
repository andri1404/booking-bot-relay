# Job login penuh untuk GitHub Actions (tanpa PC, tanpa browser).
# Alur: init -> email/submit (OTP ke inbox user) -> poll KV kode dari bot TG -> code/submit -> push session ke worker.
import json, os, sys, time
from curl_cffi import requests as cr
from wafsolver import WafSolver

WORKER_URL = os.environ["WORKER_URL"]
WORKER_SECRET = os.environ["WORKER_SECRET"]
EMAIL = os.environ["LOGIN_EMAIL"]
CHATID = os.environ["LOGIN_CHATID"]
UA = "Booking.App/71.8.1 Android/12; Type: mobile; AppStore: google; Brand: Samsung; Model: SM-A536E;"
IMPERSONATE = "chrome136"
B = "https://account.booking.com/api/identity/authenticate/v1.0"
DC = {"aid": 337862, "deviceId": "6bfc3461-0f5c-401e-90ef-f424a3581e90",
      "deviceType": "DEVICE_TYPE_ANDROID_NATIVE", "lang": "en-us",
      "libVersion": "3.3.36", "oauthClientId": "eEUpvtgPz7Gv2NSOduzD",
      "timeZone": "Asia/Jakarta", "uiLanguage": "en-us"}

def log(m): print(f"[{time.strftime('%H:%M:%S')}] {m}", flush=True)

def main():
    s = cr.Session(impersonate=IMPERSONATE)
    H = {"user-agent": UA, "content-type": "application/json; charset=UTF-8",
         "x-booking-stepup-pre-check": "enforce", "x-library": "okhttp+network-api"}

    # 1. challenge + token WAF
    r0 = s.post(B + "/otp/email/submit", headers=H, data="{}", timeout=30)
    if "challenge.js" not in r0.text:
        log(f"challenge tak terduga: {r0.status_code}"); sys.exit(1)
    token = WafSolver("account.booking.com", user_agent=UA, impersonate=IMPERSONATE).solve(r0.text)
    H2 = dict(H); H2["cookie"] = "aws-waf-token=" + token
    log(f"token WAF ok ({len(token)})")

    # 2. init + is-enabled + email/submit
    r1 = s.post(B + "/context/initialize", headers=H2,
                data=json.dumps({"action": "STEP_CONTEXT__INITIALIZE",
                                 "auth_flow_trigger": "my_account", "deviceContext": DC}), timeout=30)
    ctxv = r1.json()["context"]["value"]
    s.post(B + "/otp/is-enabled", headers=H2,
           data=json.dumps({"action": "otp/is-enabled", "context": {"value": ctxv}, "deviceContext": DC}), timeout=30)
    r2 = s.post(B + "/otp/email/submit", headers=H2,
                data=json.dumps({"action": "STEP_OTP__EMAIL__SUBMIT", "context": {"value": ctxv},
                                 "deviceContext": DC,
                                 "identifier": {"type": "IDENTIFIER_TYPE__EMAIL", "value": EMAIL}}), timeout=30)
    d2 = r2.json()
    ctx2 = (d2.get("context") or {}).get("value") or ctxv
    if r2.status_code != 200 or d2.get("nextStep") != "STEP_OTP__EMAIL_CODE":
        log(f"email/submit gagal: {r2.status_code} {r2.text[:150]}"); sys.exit(1)
    log(f"OTP terkirim ke {EMAIL} - menunggu /code dari bot (max 12 menit)")

    # 3. poll kode dari KV (user kirim /code ke bot -> worker simpan)
    code = None
    deadline = time.time() + 12 * 60
    while time.time() < deadline:
        time.sleep(4)
        rr = cr.get(f"{WORKER_URL}/relay/otpwait/{CHATID}",
                    headers={"x-relay-secret": WORKER_SECRET}, timeout=30)
        j = rr.json() if rr.status_code == 200 else {}
        if j.get("code"):
            code = j["code"]
            log(f"kode diterima dari bot: {code}")
            break
    if not code:
        log("timeout menunggu kode"); sys.exit(1)

    # 4. code/submit (dari IP & fingerprint yang SAMA = lolos cek ketat)
    r3 = s.post(B + "/otp/code/submit", headers=H2,
                data=json.dumps({"action": "STEP_OTP__CODE__SUBMIT",
                                 "authenticator": {"type": "AUTHENTICATOR_TYPE__EMAIL_OTP", "value": code.upper()},
                                 "context": {"value": ctx2}, "deviceContext": DC}), timeout=30)
    d3 = r3.json() if r3.status_code == 200 else {}
    p = d3.get("payloadAuthenticated") or {}
    if not p.get("refreshToken"):
        err = (d3.get("error") or [{}])[0].get("code", r3.text[:120])
        log(f"code/submit gagal: {err}")
        cr.post(f"{WORKER_URL}/relay/loginresult",
                headers={"x-relay-secret": WORKER_SECRET, "content-type": "application/json"},
                data=json.dumps({"chatId": CHATID, "ok": False, "error": str(err)}), timeout=30)
        sys.exit(1)
    log("LOGIN SUKSES - push session")

    # 5. push session ke worker
    rr = cr.post(f"{WORKER_URL}/relay/loginresult",
                 headers={"x-relay-secret": WORKER_SECRET, "content-type": "application/json"},
                 data=json.dumps({"chatId": CHATID, "ok": True, "email": EMAIL,
                                  "refreshToken": p.get("refreshToken"),
                                  "accessToken": p.get("accessToken"),
                                  "accessTokenExpiresIn": p.get("accessTokenExpiresIn")}), timeout=30)
    log("push:", rr.status_code, rr.text[:80])

if __name__ == "__main__":
    main()
