export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    // 1. Skip static assets to conserve Cloudflare Free Tier quota (100k req/day)
    if (/\.(css|js|png|jpg|jpeg|gif|svg|ico|woff2?|ttf|webp)$/i.test(url.pathname)) {
      return fetch(request);
    }

    // Configuration
    const cookieName = "__cf_guest_pass";
    const ttlSeconds = 1800; // 30 minutes
    const renewThreshold = 900; // Renew when < 15 minutes remain
    // Toggle via Cloudflare Env Var SLIDING_RENEWAL ("true"/"false") or hardcode boolean
    const enableSlidingRenewal = env.SLIDING_RENEWAL
      ? env.SLIDING_RENEWAL.toLowerCase() === "true"
      : true;

    const now = Math.floor(Date.now() / 1000);
    const isSafeMethod = request.method === "GET" || request.method === "HEAD";

    // 2. Collect stable network, TLS, and browser fingerprint signals
    const cf = request.cf || {};
    const fingerprint = [
      cf.asn || "0",
      cf.country || "XX",
      cf.tlsVersion || "none",
      cf.tlsCipher || "none",
      cf.httpProtocol || "none",
      request.headers.get("user-agent") || "",
      request.headers.get("accept-language") || "",
      request.headers.get("sec-ch-ua") || "",
      request.headers.get("sec-ch-ua-platform") || "",
    ].join("|");

    function toHex(buffer) {
      return [...new Uint8Array(buffer)]
        .map((b) => b.toString(16).padStart(2, "0"))
        .join("");
    }

    function timingSafeEqual(a, b) {
      if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length) {
        return false;
      }
      let mismatch = 0;
      for (let i = 0; i < a.length; i++) {
        mismatch |= a.charCodeAt(i) ^ b.charCodeAt(i);
      }
      return mismatch === 0;
    }

    async function computeHmac(expires, salt, fp) {
      const encoder = new TextEncoder();
      const key = await crypto.subtle.importKey(
        "raw",
        encoder.encode(env.HMAC_SECRET),
        { name: "HMAC", hash: "SHA-256" },
        false,
        ["sign"]
      );
      const payload = `${expires}:${salt}:${fp}`;
      const sigBuffer = await crypto.subtle.sign("HMAC", key, encoder.encode(payload));
      return toHex(sigBuffer);
    }

    async function buildCookieHeader(currentTime, fp) {
      const saltBytes = new Uint8Array(16);
      crypto.getRandomValues(saltBytes);
      const salt = toHex(saltBytes);

      const expires = currentTime + ttlSeconds;
      const signature = await computeHmac(expires, salt, fp);
      const cookieValue = `${expires}.${salt}.${signature}`;

      return `${cookieName}=${cookieValue}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${ttlSeconds}`;
    }

    async function issueCookieRedirect(targetUrl, currentTime, fp) {
      const setCookie = await buildCookieHeader(currentTime, fp);
      const redirectUrl = new URL(targetUrl.toString());
      redirectUrl.searchParams.set("_ck", "1");

      return new Response(null, {
        status: 302,
        headers: {
          Location: redirectUrl.toString(),
          "Set-Cookie": setCookie,
          "Cache-Control": "no-store",
        },
      });
    }

    // 3. Check for existing cookie
    const cookieHeader = request.headers.get("cookie") || "";
    const match = cookieHeader.match(new RegExp(`(?:^|;\\s*)${cookieName}=([^;]+)`));

    if (match) {
      const parts = match[1].split(".");
      if (parts.length !== 3) {
        return new Response("Malformed token", {
          status: 403,
          headers: { "Cache-Control": "no-store" },
        });
      }

      const [expiresStr, salt, providedSig] = parts;
      const expires = parseInt(expiresStr, 10);

      // Handle expired cookie
      if (!expires || now > expires) {
        if (!isSafeMethod) {
          return new Response("Session expired: Reload page before submitting", {
            status: 403,
            headers: { "Cache-Control": "no-store" },
          });
        }
        return issueCookieRedirect(url, now, fingerprint);
      }

      // Recompute signature with current visitor's TLS/network/browser signals
      const expectedSig = await computeHmac(expires, salt, fingerprint);

      if (!timingSafeEqual(providedSig, expectedSig)) {
        // Mismatch: Cookie was shared/replayed across different TLS, ASN, or browser
        return new Response("Access Denied: Session integrity check failed", {
          status: 403,
          headers: { "Cache-Control": "no-store" },
        });
      }

      // Strip internal check param on GET/HEAD after first redirect
      if (isSafeMethod && url.searchParams.has("_ck")) {
        url.searchParams.delete("_ck");
        return Response.redirect(url.toString(), 302);
      }

      // Forward valid request to origin
      const originResponse = await fetch(request);

      // Optional Sliding Renewal: refresh cookie silently if remaining TTL < threshold
      const remainingSeconds = expires - now;
      if (enableSlidingRenewal && remainingSeconds < renewThreshold) {
        const refreshedCookie = await buildCookieHeader(now, fingerprint);
        const response = new Response(originResponse.body, originResponse);
        response.headers.append("Set-Cookie", refreshedCookie);
        return response;
      }

      return originResponse;
    }

    // 4. No cookie present: Block POST/PUT/DELETE immediately
    if (!isSafeMethod) {
      return new Response("Forbidden: Valid session cookie required", {
        status: 403,
        headers: { "Cache-Control": "no-store" },
      });
    }

    // 5. Enforce Cookies on GET/HEAD: Block bots that ignore Set-Cookie after 1 redirect
    if (url.searchParams.get("_ck") === "1") {
      return new Response("Cookies must be enabled to access this site.", {
        status: 403,
        headers: { "Cache-Control": "no-store" },
      });
    }

    // First-time GET/HEAD visitor without cookie -> Set signed cookie & 302 redirect
    return issueCookieRedirect(url, now, fingerprint);
  },
};
