import express from "express";
import crypto from "crypto";

const app = express();
app.use(express.json());

// === ENV VARS (Railway Variables) ===
const TUYA_BASE = process.env.TUYA_BASE || "https://openapi.tuyaeu.com"; // EU
const CLIENT_ID = process.env.TUYA_CLIENT_ID;
const CLIENT_SECRET = process.env.TUYA_CLIENT_SECRET;
const API_KEY = process.env.PROXY_API_KEY; // para proteger tu proxy

if (!CLIENT_ID || !CLIENT_SECRET || !API_KEY) {
  console.error("Missing env vars: TUYA_CLIENT_ID, TUYA_CLIENT_SECRET, PROXY_API_KEY");
}

let cachedToken = null;
let tokenExpiresAt = 0;

function sha256Hex(s) {
  return crypto.createHash("sha256").update(s).digest("hex");
}
function hmacHexUpper(secret, s) {
  return crypto.createHmac("sha256", secret).update(s).digest("hex").toUpperCase();
}

function buildSign({ method, path, bodyStr, accessToken, t }) {
  const contentHash = sha256Hex(bodyStr || "");
  const stringToSign = [method, contentHash, "", path].join("\n");
  const signStr = CLIENT_ID + (accessToken || "") + t + stringToSign;
  return hmacHexUpper(CLIENT_SECRET, signStr);
}

async function tuyaFetch({ method, path, bodyObj, accessToken }) {
  const bodyStr = bodyObj ? JSON.stringify(bodyObj) : "";
  const t = Date.now().toString();
  const sign = buildSign({ method, path, bodyStr, accessToken, t });

  const headers = {
    "client_id": CLIENT_ID,
    "sign": sign,
    "t": t,
    "sign_method": "HMAC-SHA256",
  };
  if (accessToken) headers["access_token"] = accessToken;
  if (bodyObj) headers["Content-Type"] = "application/json";

  const res = await fetch(TUYA_BASE + path, {
    method,
    headers,
    body: bodyObj ? bodyStr : undefined,
  });

  const text = await res.text();
  let json;
  try { json = JSON.parse(text); } catch { json = { raw: text }; }

  if (!res.ok) {
    throw new Error(`Tuya HTTP ${res.status}: ${text}`);
  }
  return json;
}

async function getAccessToken() {
  const now = Date.now();
  if (cachedToken && now < tokenExpiresAt) return cachedToken;

  const json = await tuyaFetch({
    method: "GET",
    path: "/v1.0/token?grant_type=1",
    bodyObj: null,
    accessToken: "",
  });

  if (!json.success) throw new Error("Token failed: " + JSON.stringify(json));

  cachedToken = json.result.access_token;
  tokenExpiresAt = Date.now() + (json.result.expire_time - 60) * 1000; // margen 60s
  return cachedToken;
}

// Seguridad simple
app.use((req, res, next) => {
  const key = req.headers["x-api-key"];
  if (key !== API_KEY) return res.status(401).json({ ok: false, error: "unauthorized" });
  next();
});

// Endpoint: encender/apagar una bombilla
app.post("/light", async (req, res) => {
  try {
    const { deviceId, on } = req.body;
    if (!deviceId || typeof on !== "boolean") {
      return res.status(400).json({ ok: false, error: "deviceId + on(boolean) required" });
    }

    const token = await getAccessToken();
    const json = await tuyaFetch({
      method: "POST",
      path: `/v1.0/devices/${deviceId}/commands`,
      bodyObj: { commands: [{ code: "switch_led", value: on }] },
      accessToken: token,
    });

    return res.json({ ok: true, tuya: json });
  } catch (e) {
    return res.status(500).json({ ok: false, error: String(e.message || e) });
  }
});

const port = process.env.PORT || 3000;
app.listen(port, () => console.log("Tuya proxy listening on", port));
