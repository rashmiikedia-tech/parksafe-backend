import express from "express";
import crypto from "crypto";
import fs from "fs";

const app = express();
const PORT = process.env.PORT || 8080;
const ADMIN_PIN = process.env.ADMIN_PIN || "4321";
const RAZORPAY_WEBHOOK_SECRET = process.env.RAZORPAY_WEBHOOK_SECRET || "";
const DB_FILE = "./records.json";

// Razorpay webhook ke liye raw body zaroori hai
app.use("/api/webhook/razorpay", express.raw({ type: "application/json" }));
app.use(express.json());

function loadDB() {
  if (!fs.existsSync(DB_FILE)) return [];
  return JSON.parse(fs.readFileSync(DB_FILE, "utf8"));
}
function saveDB(rows) {
  fs.writeFileSync(DB_FILE, JSON.stringify(rows, null, 2));
}
function checkAdmin(req, res, next) {
  if (req.headers["x-admin-pin"] !== ADMIN_PIN) return res.status(401).json({ error: "Unauthorized" });
  next();
}

// 1. Register vehicle on server
app.post("/api/register", (req, res) => {
  const { ownerName, phone, vehicleNo } = req.body || {};
  if (!ownerName || !phone || !vehicleNo) return res.status(400).json({ error: "Missing fields" });

  const db = loadDB();
  const ref = "PS-" + crypto.randomBytes(3).toString("hex").toUpperCase();
  db.push({
    ref,
    ownerName,
    phone, // Server-side only; never sent to public endpoints
    vehicleNo: String(vehicleNo).toUpperCase(),
    utr: null,
    status: "PENDING_PAYMENT",
    createdAt: new Date().toISOString()
  });
  saveDB(db);
  res.json({ ok: true, ref });
});

// 2. Submit UTR for manual admin check
app.post("/api/submit-utr", (req, res) => {
  const { ref, utr } = req.body || {};
  const db = loadDB();
  const row = db.find(r => r.ref === ref);
  if (!row) return res.status(404).json({ error: "Record not found" });

  row.utr = String(utr).trim();
  row.status = "PENDING_VERIFICATION";
  saveDB(db);
  res.json({ ok: true, message: "UTR received. Waiting for Admin PIN approval." });
});

// 3. Razorpay Webhook (automatic verification on server)
app.post("/api/webhook/razorpay", (req, res) => {
  const sig = req.headers["x-razorpay-signature"];
  const expected = crypto
    .createHmac("sha256", RAZORPAY_WEBHOOK_SECRET)
    .update(req.body)
    .digest("hex");

  if (!RAZORPAY_WEBHOOK_SECRET || sig !== expected) {
    return res.status(400).json({ error: "Invalid signature" });
  }

  const event = JSON.parse(req.body.toString("utf8"));
  if (event.event === "payment.captured") {
    const payment = event.payload?.payment?.entity || {};
    const ref = payment.notes?.ref;
    if (ref) {
      const db = loadDB();
      const row = db.find(r => r.ref === ref);
      if (row) {
        row.status = "VERIFIED";
        row.paymentId = payment.id;
        saveDB(db);
      }
    }
  }
  res.json({ status: "ok" });
});

// 4. Admin panel list (masked phone in list response)
app.get("/api/admin/records", checkAdmin, (req, res) => {
  const db = loadDB().map(({ phone, ...rest }) => rest);
  res.json({ records: db.reverse() });
});

// 5. Admin PIN approval -> unlocks QR
app.post("/api/admin/approve", checkAdmin, (req, res) => {
  const { ref } = req.body || {};
  const db = loadDB();
  const row = db.find(r => r.ref === ref);
  if (!row) return res.status(404).json({ error: "Not found" });
  row.status = "VERIFIED";
  saveDB(db);
  res.json({ ok: true });
});

// 6. Public QR scan lookup (no phone exposed)
app.get("/api/public-vehicle/:ref", (req, res) => {
  const row = loadDB().find(r => r.ref === req.params.ref);
  if (!row || row.status !== "VERIFIED") return res.json({ ok: false });
  res.json({ ok: true, vehicleNo: row.vehicleNo, status: row.status });
});

// 7. Masked Call via Telephony API (Exotel / Twilio bridge)
app.post("/api/call", async (req, res) => {
  const { ref, callerPhone } = req.body || {};
  const row = loadDB().find(r => r.ref === ref && r.status === "VERIFIED");
  if (!row || !callerPhone) return res.status(400).json({ error: "Invalid request" });

  // Example: Exotel Connect API (set EXOTEL_SID, EXOTEL_TOKEN, EXOTEL_CALLER_ID in env)
  const sid = process.env.EXOTEL_SID;
  const token = process.env.EXOTEL_TOKEN;
  const callerId = process.env.EXOTEL_CALLER_ID;

  if (!sid || !token || !callerId) {
    return res.json({ ok: false, message: "Telephony API keys not configured yet." });
  }

  const form = new URLSearchParams({
    From: callerPhone,
    To: row.phone,
    CallerId: callerId
  });

  const auth = Buffer.from(`${sid}:${token}`).toString("base64");
  const resp = await fetch(`https://api.exotel.com/v1/Accounts/${sid}/Calls/connect.json`, {
    method: "POST",
    headers: { Authorization: `Basic ${auth}`, "Content-Type": "application/x-www-form-urlencoded" },
    body: form
  });

  if (!resp.ok) return res.status(502).json({ error: "Telephony provider failed" });
  res.json({ ok: true, message: "Connecting masked call..." });
});

app.listen(PORT, () => console.log(`ParkSafe backend running on ${PORT}`));