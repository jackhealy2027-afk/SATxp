// api/claude.js — Vercel serverless function
// Verifies Firebase auth token, rate-limits per user, proxies to Anthropic

const FREE_DAILY_LIMIT = 15;
const PREMIUM_DAILY_LIMIT = 500;

// In-memory rate limit store (resets on cold start, good enough for basic protection)
// For production you could swap this for Upstash Redis or Firestore
const rateLimitStore = new Map();

function getRateLimitKey(uid) {
  const today = new Date().toISOString().split("T")[0];
  return `${uid}_${today}`;
}

function checkRateLimit(uid, isPremium) {
  const key = getRateLimitKey(uid);
  const limit = isPremium ? PREMIUM_DAILY_LIMIT : FREE_DAILY_LIMIT;
  const current = rateLimitStore.get(key) || 0;
  if (current >= limit) return { allowed: false, current, limit };
  rateLimitStore.set(key, current + 1);
  return { allowed: true, current: current + 1, limit };
}

// Verify Firebase ID token using Google's public key endpoint
async function verifyFirebaseToken(idToken, projectId) {
  // Decode header to get kid
  const parts = idToken.split(".");
  if (parts.length !== 3) throw new Error("Invalid token format");

  const header = JSON.parse(Buffer.from(parts[0], "base64url").toString());
  const payload = JSON.parse(Buffer.from(parts[1], "base64url").toString());

  // Basic payload checks
  const now = Math.floor(Date.now() / 1000);
  if (payload.exp < now) throw new Error("Token expired");
  if (payload.aud !== projectId) throw new Error("Invalid audience");
  if (payload.iss !== `https://securetoken.google.com/${projectId}`) throw new Error("Invalid issuer");

  // Fetch Google's public keys
  const keysRes = await fetch(
    "https://www.googleapis.com/robot/v1/metadata/x509/securetoken@system.gserviceaccount.com"
  );
  const keys = await keysRes.json();
  const certPem = keys[header.kid];
  if (!certPem) throw new Error("Unknown signing key");

  // Verify signature using Web Crypto API (available in Vercel Edge/Node 18+)
  const crypto = globalThis.crypto || (await import("crypto")).webcrypto;

  // Import the certificate
  const certBody = certPem
    .replace("-----BEGIN CERTIFICATE-----", "")
    .replace("-----END CERTIFICATE-----", "")
    .replace(/\n/g, "");
  const certDer = Buffer.from(certBody, "base64");

  const publicKey = await crypto.subtle.importKey(
    "spki",
    certDer,
    { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
    false,
    ["verify"]
  );

  const signingInput = parts[0] + "." + parts[1];
  const signature = Buffer.from(parts[2], "base64url");

  const valid = await crypto.subtle.verify(
    "RSASSA-PKCS1-v1_5",
    publicKey,
    signature,
    Buffer.from(signingInput)
  );

  if (!valid) throw new Error("Invalid signature");

  return payload; // { uid: payload.sub, ... }
}

export default async function handler(req, res) {
  // CORS headers — allow your deployed domain + localhost for dev
  const allowedOrigins = [
    process.env.ALLOWED_ORIGIN || "*",
  ];
  const origin = req.headers.origin || "";
  res.setHeader("Access-Control-Allow-Origin", allowedOrigins.includes("*") ? "*" : (allowedOrigins.includes(origin) ? origin : allowedOrigins[0]));
  res.setHeader("Access-Control-Allow-Methods", "POST, OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type, Authorization");

  if (req.method === "OPTIONS") return res.status(200).end();
  if (req.method !== "POST") return res.status(405).json({ error: "Method not allowed" });

  try {
    // 1. Verify Firebase auth token
    const authHeader = req.headers.authorization || "";
    if (!authHeader.startsWith("Bearer ")) {
      return res.status(401).json({ error: "Missing auth token" });
    }
    const idToken = authHeader.slice(7);
    const projectId = process.env.FIREBASE_PROJECT_ID || "investing-f";

    let tokenPayload;
    try {
      tokenPayload = await verifyFirebaseToken(idToken, projectId);
    } catch (e) {
      return res.status(401).json({ error: "Invalid auth token: " + e.message });
    }

    const uid = tokenPayload.sub;
    if (!uid) return res.status(401).json({ error: "No UID in token" });

    // 2. Parse request body
    const { prompt, maxTokens = 1000, isPremium = false } = req.body;
    if (!prompt || typeof prompt !== "string" || prompt.length > 8000) {
      return res.status(400).json({ error: "Invalid prompt" });
    }

    // 3. Check rate limit
    const rateCheck = checkRateLimit(uid, isPremium);
    if (!rateCheck.allowed) {
      return res.status(429).json({
        error: isPremium
          ? `Daily limit of ${rateCheck.limit} requests reached. Resets at midnight.`
          : `Free daily limit of ${rateCheck.limit} questions reached. Upgrade to Premium for more.`,
        code: "RATE_LIMITED",
      });
    }

    // 4. Call Anthropic
    const apiKey = process.env.ANTHROPIC_API_KEY;
    if (!apiKey) return res.status(500).json({ error: "Server not configured" });

    const anthropicRes = await fetch("https://api.anthropic.com/v1/messages", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "x-api-key": apiKey,
        "anthropic-version": "2023-06-01",
      },
      body: JSON.stringify({
        model: "claude-haiku-4-5-20251001",
        max_tokens: Math.min(Number(maxTokens), 1500),
        messages: [{ role: "user", content: prompt }],
      }),
    });

    if (!anthropicRes.ok) {
      const errBody = await anthropicRes.json().catch(() => ({}));
      return res.status(502).json({ error: errBody?.error?.message || "AI service error" });
    }

    const data = await anthropicRes.json();
    const text = data.content?.map((b) => b.text || "").join("") || "";

    return res.status(200).json({ text });

  } catch (e) {
    console.error("Handler error:", e);
    return res.status(500).json({ error: "Internal server error" });
  }
}
