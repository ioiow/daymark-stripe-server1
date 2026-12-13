"""Small WSGI bridge between Daymark installations and Stripe Checkout."""
import hashlib
import hmac
import json
import logging
import os
import re
import secrets
import sqlite3
import time
from contextlib import contextmanager
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

API_VERSION = "2026-11-18.endive"
LOG = logging.getLogger("daymark.stripe")
TOKEN_FORMAT = re.compile(r"[A-Za-z0-9_-]{43}")
PAYMENT_EVENTS = {
    "checkout.session.completed", "checkout.session.async_payment_succeeded",
    "checkout.session.async_payment_failed", "checkout.session.expired",
    "invoice.paid", "invoice.payment_failed", "customer.subscription.updated",
    "customer.subscription.deleted", "charge.refunded", "charge.dispute.created",
    "charge.dispute.closed",
}
MANAGEABLE = {"active", "past_due", "unpaid", "trialing", "paused", "incomplete"}


class Failure(Exception):
    def __init__(self, status, code):
        super().__init__(code)
        self.status = status
        self.code = code


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


class Stripe:
    def __init__(self, key):
        self.key = key
        self.http = build_opener(NoRedirect())

    def call(self, path, fields=None, *, write=False, idempotency=None):
        data = urlencode(fields or {}).encode()
        endpoint = "https://api.stripe.com/v1/" + path
        if data and not write:
            endpoint += "?" + data.decode()
        headers = {"Authorization": "Bearer " + self.key, "Stripe-Version": API_VERSION}
        if idempotency:
            headers["Idempotency-Key"] = idempotency
        req = Request(endpoint, data=data if write else None, headers=headers)
        try:
            with self.http.open(req, timeout=7) as reply:
                return json.load(reply)
        except HTTPError as error:
            LOG.warning("Stripe HTTP %s, request %s", error.code, error.headers.get("Request-Id"))
            raise Failure("502 Bad Gateway", "stripe_unavailable") from None
        except (URLError, OSError, ValueError):
            raise Failure("502 Bad Gateway", "stripe_unavailable") from None

    def pages(self, path, fields):
        fields = dict(fields, limit=100)
        while True:
            batch = self.call(path, fields)
            rows = batch["data"]
            yield from rows
            if not batch["has_more"]:
                break
            fields["starting_after"] = rows[-1]["id"]


class Daymark:
    def __init__(self, config, stripe=None):
        self.origin = (config.get("DAYMARK_ORIGIN") or config.get("RENDER_EXTERNAL_URL", "")).rstrip("/")
        url = urlsplit(self.origin)
        if url.scheme != "https" or not url.netloc or url.path or url.query or url.fragment or url.username:
            raise ValueError("DAYMARK_ORIGIN must be the public HTTPS origin")
        self.price = config["DAYMARK_STRIPE_PRICE"]
        self.portal = config["DAYMARK_STRIPE_PORTAL"]
        self.key = config["STRIPE_SECRET_KEY"]
        self.signing = config.get("STRIPE_WEBHOOK_SECRET", "").encode()
        self.db_path = config["DAYMARK_DB"]
        self.private = config.get("DAYMARK_TEST_INVITE", "")
        if self.private and not re.fullmatch(r"[A-Za-z0-9_-]{16,128}", self.private):
            raise ValueError("Invalid closed-test invitation code")
        self.live = self.key.startswith(("sk_live_", "rk_live_"))
        for value, prefix in ((self.price, "price_"), (self.portal, "bpc_")):
            if not re.fullmatch(prefix + r"[A-Za-z0-9]+", value):
                raise ValueError("Invalid Stripe resource ID")
        if (self.signing and not self.signing.startswith(b"whsec_")) or not self.key.startswith(
            ("sk_live_", "rk_live_", "sk_test_", "rk_test_")
        ):
            raise ValueError("Stripe credentials are missing or invalid")
        self.stripe = stripe or Stripe(self.key)
        with self.db() as conn:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.executescript("""
                CREATE TABLE IF NOT EXISTS installation (
                    id TEXT PRIMARY KEY, digest TEXT NOT NULL UNIQUE,
                    customer TEXT UNIQUE, checkout TEXT, attempt TEXT,
                    attempt_time INTEGER, snapshot TEXT, checked INTEGER NOT NULL DEFAULT 0,
                    revision INTEGER NOT NULL DEFAULT 0
                );
            """)

    @contextmanager
    def db(self, write=False):
        conn = sqlite3.connect(self.db_path, timeout=12)
        conn.row_factory = sqlite3.Row
        try:
            if write:
                conn.execute("BEGIN IMMEDIATE")
            with conn:
                yield conn
        finally:
            conn.close()

    def install(self):
        token = secrets.token_urlsafe(32)
        install_id = "daymark_" + secrets.token_hex(16)
        with self.db(write=True) as conn:
            conn.execute("INSERT INTO installation (id, digest) VALUES (?, ?)",
                         (install_id, self.digest(token)))
        return {"id": install_id, "token": token}

    @staticmethod
    def digest(token):
        return hashlib.sha256(token.encode()).hexdigest()

    def identity(self, authorization):
        token = authorization.removeprefix("Bearer ")
        if authorization != "Bearer " + token or not TOKEN_FORMAT.fullmatch(token):
            raise Failure("401 Unauthorized", "invalid_installation")
        with self.db() as conn:
            row = conn.execute("SELECT * FROM installation WHERE digest = ?",
                               (self.digest(token),)).fetchone()
        if row is None:
            raise Failure("401 Unauthorized", "invalid_installation")
        return row

    def checked_price(self):
        price = self.stripe.call("prices/" + self.price)
        recurring = price.get("recurring") or {}
        if (not price.get("active") or price.get("livemode") != self.live
                or recurring.get("interval") != "month" or recurring.get("interval_count") != 1
                or recurring.get("trial_period_days")
                or (self.live and price.get("unit_amount", 0) < 799 and not self.private)
                or (self.private and (price.get("currency") != "eur" or price.get("unit_amount") != 50))):
            raise Failure("503 Service Unavailable", "invalid_price")

    def subscriptions(self, row):
        if not row["customer"]:
            return []
        return [
            sub for sub in self.stripe.pages("subscriptions", {"customer": row["customer"], "status": "all"})
            if sub.get("metadata", {}).get("daymark_installation") == row["id"]
        ]

    def paid_amount(self, invoice):
        # This plan requires an actual paid Stripe charge, including for renewals.
        total = 0
        for item in self.stripe.pages("invoice_payments", {
            "invoice": invoice["id"], "status": "paid",
            "expand[0]": "data.payment.payment_intent.latest_charge",
        }):
            payment = item.get("payment") or {}
            intent = payment.get("payment_intent")
            if not isinstance(intent, dict):
                continue
            charge = intent.get("latest_charge")
            if not isinstance(charge, dict) or not charge.get("paid") or charge.get("disputed"):
                continue
            total += max(0, item["amount_paid"] - charge.get("amount_refunded", 0))
        return total

    def expires(self, sub, now):
        for invoice in self.stripe.pages("invoices", {"subscription": sub["id"], "status": "paid"}):
            lines = invoice["lines"]
            if lines["has_more"]:
                rows = self.stripe.pages("invoices/" + invoice["id"] + "/lines", {})
            else:
                rows = lines["data"]
            eligible = [line["period"]["end"] for line in rows
                        if (line.get("pricing") or {}).get("price_details", {}).get("price") == self.price
                        and line["period"]["start"] <= now < line["period"]["end"]]
            if eligible and self.paid_amount(invoice) > 0:
                return max(eligible)
        return 0

    def status(self, row):
        now = int(time.time())
        if row["snapshot"] and now - row["checked"] < 15:
            state = json.loads(row["snapshot"])
            if not state["valid_until"] or state["valid_until"] > now * 1000:
                return state
        subs = self.subscriptions(row)
        until = max((self.expires(sub, now) for sub in subs), default=0) * 1000
        pending = False
        if not until and row["checkout"]:
            session = self.stripe.call("checkout/sessions/" + row["checkout"])
            pending = session["status"] == "open" or (
                session["status"] == "complete"
                and (now < session.get("expires_at", 0) + 120 or any(
                    sub["status"] == "incomplete" for sub in subs))
            )
        state = {"valid_until": until, "can_manage": bool(subs), "checkout_pending": pending}
        with self.db(write=True) as conn:
            conn.execute("UPDATE installation SET snapshot = ?, checked = ? WHERE id = ? AND revision = ?",
                         (json.dumps(state), now, row["id"], row["revision"]))
        return state

    def checkout(self, row):
        if self.live and not self.signing:
            raise Failure("503 Service Unavailable", "webhook_not_configured")
        self.checked_price()
        install_id = row["id"]
        self.ensure_customer(install_id)
        now = int(time.time())
        with self.db(write=True) as conn:
            row = conn.execute("SELECT * FROM installation WHERE id = ?", (install_id,)).fetchone()
            if any(sub["status"] in MANAGEABLE for sub in self.subscriptions(row)):
                raise Failure("409 Conflict", "subscription_exists")
            if row["checkout"]:
                session = self.stripe.call("checkout/sessions/" + row["checkout"])
                if session["status"] == "open":
                    return {"url": session["url"]}
            if not row["attempt"] or row["checkout"] or now >= row["attempt_time"] + 3600:
                attempt = secrets.token_hex(16)
                started = now
                conn.execute("UPDATE installation SET checkout = NULL, attempt = ?, attempt_time = ? WHERE id = ?",
                             (attempt, started, install_id))
            else:
                attempt, started = row["attempt"], row["attempt_time"]
        return self.open_session(install_id, attempt, started)

    def ensure_customer(self, install_id):
        with self.db(write=True) as conn:
            row = conn.execute("SELECT customer FROM installation WHERE id = ?", (install_id,)).fetchone()
            if not row["customer"]:
                customer = self.stripe.call("customers", {"metadata[daymark_installation]": install_id},
                                            write=True, idempotency=install_id + "_customer")
                conn.execute("UPDATE installation SET customer = ? WHERE id = ?", (customer["id"], install_id))

    def open_session(self, install_id, attempt, started):
        with self.db(write=True) as conn:
            row = conn.execute("SELECT * FROM installation WHERE id = ?", (install_id,)).fetchone()
            if row["attempt"] != attempt:
                raise Failure("409 Conflict", "checkout_changed")
            if row["checkout"]:
                session = self.stripe.call("checkout/sessions/" + row["checkout"])
                if session["status"] == "open":
                    return {"url": session["url"]}
                raise Failure("409 Conflict", "checkout_changed")
            checkout = {
                "mode": "subscription", "customer": row["customer"],
                "adaptive_pricing[enabled]": "false",
                "line_items[0][price]": self.price, "line_items[0][quantity]": 1,
                "client_reference_id": install_id,
                "subscription_data[metadata][daymark_installation]": install_id,
                "expires_at": started + 3600,
                "integration_identifier": "daymark_a731c8d2",
                "success_url": self.origin + "/return?completed=1",
                "cancel_url": self.origin + "/return",
            }
            if self.private:
                checkout["currency"] = "eur"
            session = self.stripe.call("checkout/sessions", checkout, write=True,
                                       idempotency="daymark_checkout_" + attempt)
            conn.execute("""UPDATE installation SET checkout = ?, checked = 0, revision = revision + 1
                            WHERE id = ?""", (session["id"], install_id))
            return {"url": session["url"]}

    def open_portal(self, row):
        if not row["customer"] or not self.subscriptions(row):
            raise Failure("409 Conflict", "no_subscription")
        session = self.stripe.call("billing_portal/sessions", {
            "configuration": self.portal, "customer": row["customer"],
            "return_url": self.origin + "/return",
        }, write=True)
        return {"url": session["url"]}

    def webhook(self, raw, header):
        if not self.signing:
            raise Failure("503 Service Unavailable", "webhook_not_configured")
        signature = header.split(",")
        stamps = [part[2:] for part in signature if part.startswith("t=")]
        if len(stamps) != 1 or not stamps[0].isascii() or not stamps[0].isdigit() or len(stamps[0]) > 12:
            raise Failure("400 Bad Request", "invalid_signature")
        timestamp = stamps[0]
        if abs(int(time.time()) - int(timestamp)) > 300:
            raise Failure("400 Bad Request", "invalid_signature")
        digest = hmac.new(self.signing, timestamp.encode() + b"." + raw, hashlib.sha256).hexdigest()
        if not any(hmac.compare_digest(digest, part[3:]) for part in signature if part.startswith("v1=")):
            raise Failure("400 Bad Request", "invalid_signature")
        event = json.loads(raw)
        if event["livemode"] == self.live and event["type"] in PAYMENT_EVENTS:
            obj = event["data"]["object"]
            customer = obj.get("customer")
            if not customer and event["type"].startswith("charge.dispute.") and obj.get("charge"):
                customer = self.stripe.call("charges/" + obj["charge"]).get("customer")
            if customer:
                with self.db(write=True) as conn:
                    conn.execute("""UPDATE installation SET checked = 0, revision = revision + 1
                                    WHERE customer = ?""", (customer,))
        return {"received": True}

    def route(self, env):
        method, path = env["REQUEST_METHOD"], env["PATH_INFO"]
        if method == "POST" and path == "/stripe/webhook":
            length = int(env.get("CONTENT_LENGTH") or "0")
            if not 0 < length <= 1024 * 1024:
                raise Failure("400 Bad Request", "invalid_length")
            return "200 OK", self.webhook(env["wsgi.input"].read(length), env.get("HTTP_STRIPE_SIGNATURE", ""))
        if method == "GET" and path == "/health":
            with self.db() as conn:
                conn.execute("SELECT id FROM installation LIMIT 1").fetchone()
            return "200 OK", {"status": "ok"}
        if method == "POST" and path == "/install":
            invite = env.get("HTTP_X_DAYMARK_INVITE", "").encode()
            if self.private and not hmac.compare_digest(self.private.encode(), invite):
                raise Failure("403 Forbidden", "invitation_required")
            return "201 Created", self.install()
        if method == "GET" and path == "/status":
            return "200 OK", self.status(self.identity(env.get("HTTP_AUTHORIZATION", "")))
        if method == "POST" and path in ("/checkout", "/portal"):
            row = self.identity(env.get("HTTP_AUTHORIZATION", ""))
            return "200 OK", self.checkout(row) if path == "/checkout" else self.open_portal(row)
        raise Failure("404 Not Found", "not_found")

    def __call__(self, env, start_response):
        kind = "application/json; charset=utf-8"
        if env["REQUEST_METHOD"] == "GET" and env["PATH_INFO"] == "/return":
            status = "200 OK"
            kind = "text/html; charset=utf-8"
            body = ('<!doctype html><html lang="ru"><meta charset="utf-8">'
                    '<meta name="viewport" content="width=device-width, initial-scale=1">'
                    '<title>Daymark Pro+</title><main><h1>Daymark Pro+</h1>'
                    '<p>Вернитесь в Daymark. Приложение проверит актуальный статус подписки.</p>'
                    '</main></html>').encode()
        else:
            try:
                status, result = self.route(env)
            except Failure as error:
                status, result = error.status, {"error": error.code}
            except (KeyError, ValueError, UnicodeError):
                LOG.exception("Malformed response or request")
                status, result = "502 Bad Gateway", {"error": "invalid_data"}
            except sqlite3.Error:
                LOG.exception("Subscription storage unavailable")
                status, result = "503 Service Unavailable", {"error": "storage_unavailable"}
            body = json.dumps(result).encode()
        start_response(status, [("Content-Type", kind), ("Content-Length", str(len(body))),
                                ("Cache-Control", "no-store"), ("X-Content-Type-Options", "nosniff"),
                                ("Referrer-Policy", "no-referrer")])
        return [body]


def create_app():
    return Daymark(os.environ)
