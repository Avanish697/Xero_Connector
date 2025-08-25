# app_xero.py
import os
import time
import secrets
from urllib.parse import urlencode
from flask import Flask, session, redirect, request, url_for, render_template, flash
import requests
from dotenv import load_dotenv

load_dotenv()

app = Flask(__name__)
app.config.update(
    SESSION_COOKIE_NAME="xero_session",
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",   # try "None" if still not working
    SESSION_COOKIE_SECURE=False      # allow over http://localhost
)

app.secret_key = os.environ.get("FLASK_SECRET_KEY") or secrets.token_urlsafe(16)

# ---- Xero OAuth client ----
XERO_CLIENT_ID = os.environ["XERO_CLIENT_ID"]
XERO_CLIENT_SECRET = os.environ["XERO_CLIENT_SECRET"]

AUTH_URL = "https://login.xero.com/identity/connect/authorize"
TOKEN_URL = "https://identity.xero.com/connect/token"
CONNECTIONS_URL = "https://api.xero.com/connections"
API_BASE = "https://api.xero.com/api.xro/2.0"

# Choose scopes based on what you plan to read
OAUTH_SCOPES = "openid profile email offline_access accounting.transactions accounting.settings accounting.contacts accounting.reports.read accounting.journals.read accounting.attachments accounting.reports.read accounting.budgets.read"

# -------- Helpers --------
def _now() -> int:
    return int(time.time())

def _have_token() -> bool:
    return "access_token" in session and "tenant_id" in session

def _auth_headers(token: str, tenant_id: str, extra=None):
    h = {
        "Authorization": f"Bearer {token}",
        "Xero-tenant-id": tenant_id,
        "Accept": "application/json",
    }
    if extra:
        h.update(extra)
    return h

def _exchange_code_for_token(code: str):
    resp = requests.post(
        TOKEN_URL,
        data={
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": url_for("callback", _external=True),
        },
        auth=(XERO_CLIENT_ID, XERO_CLIENT_SECRET),
    )
    resp.raise_for_status()
    return resp.json()

def _refresh_token():
    if "refresh_token" not in session:
        return
    resp = requests.post(
        TOKEN_URL,
        data={
            "grant_type": "refresh_token",
            "refresh_token": session["refresh_token"],
        },
        auth=(XERO_CLIENT_ID, XERO_CLIENT_SECRET),
    )
    resp.raise_for_status()
    tj = resp.json()
    session["access_token"] = tj["access_token"]
    if "refresh_token" in tj:
        session["refresh_token"] = tj["refresh_token"]
    session["token_expiry"] = _now() + int(tj.get("expires_in", 1800)) - 30

def _ensure_fresh_token():
    if "token_expiry" in session and _now() >= session["token_expiry"]:
        _refresh_token()

def xero_get(path, params=None):
    _ensure_fresh_token()
    token = session["access_token"]
    tenant_id = session["tenant_id"]
    resp = requests.get(API_BASE + path, headers=_auth_headers(token, tenant_id), params=params)
    resp.raise_for_status()
    return resp.json()

# -------- Routes --------
@app.route("/")
def index():
    user = session.get("user")
    return render_template("index.html", user=user)

@app.route("/login")
def login():
    state = secrets.token_urlsafe(16)
    session['oauth_state'] = state
    redirect_uri = url_for("callback", _external=True).replace("127.0.0.1", "localhost")
    params = {
        "response_type": "code",
        "client_id": XERO_CLIENT_ID,
        "redirect_uri": redirect_uri,
        "scope": OAUTH_SCOPES,
        "state": state,
    }
    auth_url = AUTH_URL + "?" + urlencode(params)
    return redirect(auth_url)

@app.route("/callback")
def callback():
    error = request.args.get("error")
    if error:
        flash(error)
        return redirect(url_for("index"))

    code = request.args.get("code")
    state = request.args.get("state")
    if not code:
        return "Auth failed: Missing authorization code", 400
    if state != session.get("oauth_state"):
        return "Auth failed: Invalid state", 400

    token_resp = requests.post(
        TOKEN_URL,
        data={
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": url_for("callback", _external=True).replace("127.0.0.1", "localhost"),
        },
        auth=(XERO_CLIENT_ID, XERO_CLIENT_SECRET)
    )
    if token_resp.status_code != 200:
        return f"Token exchange failed: {token_resp.text}", 400

    token_json = token_resp.json()
    access_token = token_json.get("access_token")
    refresh_token = token_json.get("refresh_token")
    if not access_token:
        return f"Failed to get access token: {token_json}", 400

    session['access_token'] = access_token
    session['refresh_token'] = refresh_token

    conn_resp = requests.get(CONNECTIONS_URL, headers={"Authorization": f"Bearer {access_token}"})
    if conn_resp.status_code != 200:
        return f"Failed to fetch tenant_id: {conn_resp.text}", 400
    conns = conn_resp.json()
    if not conns:
        return "No Xero connections found", 400

    session["tenant_id"] = conns[0]["tenantId"]
    return redirect(url_for("profile"))

@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("index"))

@app.route("/profile")
def profile():
    if not _have_token():
        return redirect(url_for("index"))
    return render_template("profile.html", user=session)

# -------- Data Endpoints --------
@app.route("/data/<kind>")
def data(kind):
    if not _have_token():
        return redirect(url_for("index"))

    try:
        if kind == "organisation":
            orgs = xero_get("/Organisation").get("Organisations", [])
            rows = []
            if orgs:
                o = orgs[0]
                rows = [
                    ("Name", o.get("Name")),
                    ("Legal Name", o.get("LegalName")),
                    ("CountryCode", o.get("CountryCode")),
                    ("BaseCurrency", o.get("BaseCurrency")),
                    ("OrganisationID", o.get("OrganisationID")),
                ]
            return render_template("data.html", title="Organisation", rows=rows)

        if kind == "accounts":
            acc = xero_get("/Accounts").get("Accounts", [])
            rows = [(a.get("Name"), a.get("Code")) for a in acc]
            return render_template("data.html", title=f"Accounts ({len(rows)})", rows=rows)

        if kind == "contacts":
            cons = xero_get("/Contacts").get("Contacts", [])
            rows = [(c.get("Name"), c.get("EmailAddress")) for c in cons]
            return render_template("data.html", title=f"Contacts ({len(rows)})", rows=rows)

        if kind == "invoices_recent":
            invs = xero_get("/Invoices", params={"order": "UpdatedDateUTC DESC"}).get("Invoices", [])
            invs = invs[:10]
            rows = [(i.get("InvoiceNumber"), f"{i.get('Total')}", i.get("Status")) for i in invs]
            return render_template("data.html", title="Invoices (Recent 10)", rows=rows)

        if kind == "invoices_by_status":
            status = request.args.get("status", "AUTHORISED")
            where = f'Status=="{status}"'
            invs = xero_get("/Invoices", params={"where": where, "order": "UpdatedDateUTC DESC"}).get("Invoices", [])
            rows = [(i.get("InvoiceNumber"), f"{i.get('Total')}", i.get("Status")) for i in invs[:20]]
            return render_template("data.html", title=f"Invoices (Status={status})", rows=rows)

        if kind == "payments_recent":
            pays = xero_get("/Payments", params={"order": "UpdatedDateUTC DESC"}).get("Payments", [])
            pays = pays[:10]
            rows = [(p.get("PaymentID"), f"{(p.get('Amount'))}", (p.get("Date"))) for p in pays]
            return render_template("data.html", title="Payments (Recent 10)", rows=rows)

        if kind == "bank_transactions_recent":
            bt = xero_get("/BankTransactions", params={"order": "UpdatedDateUTC DESC"}).get("BankTransactions", [])
            bt = bt[:10]
            rows = [(t.get("BankTransactionID"), t.get("Type"), f"{t.get('Total')}") for t in bt]
            return render_template("data.html", title="Bank Transactions (Recent 10)", rows=rows)

        if kind == "journals_recent":
            j = xero_get("/Journals", params={"order": "JournalDate DESC"}).get("Journals", [])
            j = j[:10]
            rows = [(jr.get("JournalNumber"), jr.get("JournalDate"),
                     sum((ln.get("NetAmount", 0) or 0) for ln in jr.get("JournalLines", []))) for jr in j]
            return render_template("data.html", title="Journals (Recent 10)", rows=rows)

        # ------- Additional Endpoints -------
        if kind == "credit_notes":
            cn = xero_get("/CreditNotes").get("CreditNotes", [])
            rows = [(c.get("CreditNoteID"), c.get("Status")) for c in cn[:20]]
            return render_template("data.html", title="Credit Notes", rows=rows)

        if kind == "prepayments":
            pp = xero_get("/Prepayments").get("Prepayments", [])
            rows = [(p.get("PrepaymentID"), p.get("Type")) for p in pp[:20]]
            return render_template("data.html", title="Prepayments", rows=rows)

        if kind == "overpayments":
            op = xero_get("/Overpayments").get("Overpayments", [])
            rows = [(o.get("OverpaymentID"), o.get("Type")) for o in op[:20]]
            return render_template("data.html", title="Overpayments", rows=rows)

        if kind == "items":
            it = xero_get("/Items").get("Items", [])
            rows = [(i.get("ItemID"), i.get("Name")) for i in it[:20]]
            return render_template("data.html", title="Items", rows=rows)

        if kind == "employees":
            emps = xero_get("/Employees").get("Employees", [])
            rows = [(e.get("EmployeeID"), e.get("FirstName") + " " + e.get("LastName")) for e in emps]
            return render_template("data.html", title="Employees", rows=rows)

        if kind == "budgets":
            b = xero_get("/Budgets").get("Budgets", [])
            rows = [(bd.get("BudgetID"), bd.get("Type")) for bd in b]
            return render_template("data.html", title="Budgets", rows=rows)

        if kind == "reports_profitloss":
            rpt = xero_get("/Reports/ProfitAndLoss").get("Reports", [])
            rows = [(r.get("ReportID", ""), r.get("ReportName", "")) for r in rpt]
            return render_template("data.html", title="Profit & Loss Report", rows=rows)

        if kind == "reports_balancesheet":
            rpt = xero_get("/Reports/BalanceSheet").get("Reports", [])
            rows = [(r.get("ReportID", ""), r.get("ReportName", "")) for r in rpt]
            return render_template("data.html", title="Balance Sheet Report", rows=rows)

        return "Unknown kind", 400

    except requests.HTTPError as e:
        return render_template("data.html", title="Error", rows=[("Xero API Error", e.response.text)])

@app.route("/session")
def dump_session():
    return dict(session)

if __name__ == "__main__":
    app.run(debug=True, port=5001, host="localhost")
