---
name: web-security-dsgvo
description: "Technical web security and GDPR/ePrivacy (incl. German GDPR/ePrivacy) audit (XSS, CSP/headers, VITE_ secrets, pre-consent fonts/CDNs/trackers, cookies, PII, Impressum/Datenschutz). Use when auditing or hardening websites, web apps, or web games for security or GDPR compliance. Do NOT use for pure macOS/Linux OS/VPN/firewall audits or non-web CLI tools."
---

# Web Security & GDPR (Technical Audit)

Perform a structured, evidence-based technical security and privacy (GDPR / TDDDG) audit of a web project (Vite, React, TypeScript, static sites, or web games).

> **Scope note:** This is a **technical** audit. It verifies observable code, headers, network requests, and browser storage, and does **not** replace formal legal advice (formal legal counsel).

---

## Phase 1: Static Code & Build Audit

Inspect the codebase (`src/`, `index.html`, `vite.config.*`, `package.json`, server/API routes, deployment configs such as `vercel.json`, `netlify.toml`, `nginx.conf`, `_headers`, `wrangler.*`):

1. **XSS & DOM Injection**
   - Search for `dangerouslySetInnerHTML`, `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, `eval(`, `new Function(`.
   - Check dynamic `href` / `src` values for unvalidated `javascript:` or `data:` URLs.
   - Check Markdown/rich-text renderers for sanitization (e.g., DOMPurify / strict schema).
   - Check `window.addEventListener("message", ...)` handlers for explicit `event.origin` validation.

2. **Secrets & Client Bundle Hygiene (Vite)**
   - Verify no private API keys, tokens, DB URLs, or secrets are prefixed with `VITE_` (all `VITE_*` variables are embedded into public client JS).
   - Check for hardcoded secrets/credentials in `src/`, `public/`, or `index.html`.
   - Check `vite.config.*` for `build.sourcemap: true` in production (prefer `false` or `'hidden'` for error tracking only).
   - Verify `.env*` files (except `.env.example`) are in `.gitignore`.

3. **Backend / API / Auth (if present)**
   - Check auth & authorization checks on every protected route/endpoint (IDOR / missing ownership checks).
   - Verify schema-based input validation (e.g., Zod) on request bodies, query params, and headers.
   - Check CORS configuration: flag `Access-Control-Allow-Origin: *` combined with credentials or overly permissive origin reflection.
   - Check for open redirects (`redirect` / `next` / `returnUrl` query params) and missing rate limiting on auth/contact forms.

4. **Dependencies & SAST**
   - Run the project's lockfile audit (`npm audit --omit=dev` / `pnpm audit` / `bun pm audit`) and report High/Critical vulnerabilities.
   - If a Semgrep MCP server or `semgrep` CLI is available, run a local scan on `src/` (and server code) and include confirmed findings (filter false positives).

---

## Phase 2: Live Browser Audit (via Chrome DevTools MCP)

When a local dev/preview server (e.g. `http://localhost:5173` or `http://localhost:4173`) or staging URL is reachable, run these checks in a **fresh browser state before interacting with any consent banner**:

1. **Pre-Consent Network Audit (GDPR / Art. 6 / § 25 TDDDG)**
   - Record all outbound network requests on initial page load **before any consent click**.
   - Flag any third-party request that leaks user IP/metadata without consent, especially:
     - External fonts (`fonts.googleapis.com`, `fonts.gstatic.com`, Typekit, CDN fonts) — recommend self-hosting via `@fontsource/*` or local `public/fonts/`.
     - External CDNs (`unpkg.com`, `cdn.jsdelivr.net`, `cdnjs.cloudflare.com`, external icon/script CDNs).
     - Analytics, pixels, tag managers (Google Analytics, GTM, Meta Pixel, Hotjar, Clarity, unconfigured error trackers).
     - Embedded third-party iframes loaded eagerly (YouTube, Vimeo, Google Maps, Calendly, reCAPTCHA) — recommend a 2-click placeholder or privacy-friendly alternative.

2. **Pre-Consent Storage & Cookies (§ 25 TDDDG)**
   - Inspect all cookies, `localStorage`, `sessionStorage`, and `IndexedDB` entries created on initial load before consent.
   - Flag any non-strictly-necessary tracking, preference, or third-party cookies/storage keys.
   - Verify session/auth cookies have `HttpOnly`, `Secure` (on HTTPS), and `SameSite=Lax` or `Strict`.

3. **Consent Banner Verification (only if non-essential services are used)**
   - Verify "Reject / Essential only" is as easy and prominent on the first layer as "Accept" (no dark patterns, no pre-selected non-essential categories).
   - Verify rejecting actually keeps third-party requests and cookies blocked, and that consent can be revoked easily later.
   - If the site uses **no** non-essential cookies/trackers/third-party embeds, note that a cookie banner is typically unnecessary.

4. **HTTP Security Headers**
   - Inspect response headers of the main HTML document and API endpoints:
     - `Content-Security-Policy` (CSP): present? Avoid `'unsafe-inline'` / `'unsafe-eval'` where feasible; check `frame-ancestors`, `object-src 'none'`, `base-uri 'self'`. *(Note: WebGL/WASM games using `three`/`phaser` may require `'wasm-unsafe-eval'` or `blob:` workers if actually needed — flag unnecessary wildcards.)*
     - `Strict-Transport-Security` (HSTS — required on HTTPS production/staging).
     - `X-Content-Type-Options: nosniff`
     - `Referrer-Policy` (e.g., `strict-origin-when-cross-origin` or `no-referrer`)
     - `Permissions-Policy` (disable unused features like `camera=(), microphone=(), geolocation=()`)
   - Note when testing on `vite dev` that production headers usually live in host config (`vercel.json`, `netlify.toml`, `nginx.conf`, Cloudflare `_headers`, etc.) — verify those config files too.

5. **Runtime & Console Hygiene**
   - Check console errors, CSP violations, mixed content (`http://` on `https://`), and accidental PII logging (`console.log` printing form fields, emails, tokens).

---

## Phase 3: Forms, Legal Links & Data Minimization (GDPR)

1. **Forms (Contact, Auth, Intake, Checkout)**
   - Check **data minimization**: are non-essential fields wrongly marked `required`?
   - Check that no marketing/newsletter consent checkbox is pre-checked (`defaultChecked` / `checked`).
   - Check for a clear privacy notice link near form submission and note any third-party form/email/CRM endpoints that require a Data Processing Agreement (DPA) and disclosure in the Privacy Policy.
   - Verify PII is never placed in URL query strings (where it leaks into browser history, server logs, and `Referer` headers).

2. **Mandatory Links Accessibility**
   - Check that **Legal Notice / Imprint** (e.g., § 5 DDG in Germany) and **Privacy Policy** (GDPR Art. 13) links are present in the layout/footer and remain clickable even if a consent modal is open.

3. **Data & Logging Hygiene**
   - Check error reporting (Sentry, custom loggers, server logs) for scrubbing of PII (emails, names, free-text user messages, auth headers, IPs).

---

## Report Format

Present findings cleanly grouped by severity:
- **Critical** (active secret exposure, exploitable XSS/auth bypass, unconsented third-party tracking with sensitive PII)
- **High** (pre-consent Google Fonts/analytics/iframes, missing CSP/auth cookie flags, high-severity CVEs, `VITE_` secret leaks)
- **Medium** (missing hardening headers, production source maps enabled, dark-pattern consent UI, overly broad CORS)
- **Low / Improvements** (minor header tuning, cleanup)
- **Verified / OK** (checks that passed cleanly)

For every finding, provide:
1. **Location / Evidence** (exact file path & line number, or exact URL / header / cookie observed)
2. **Risk** (Security or GDPR/ePrivacy impact)
3. **Concrete Fix** (ready-to-apply code or config snippet)

End with a brief reminder that this technical audit does not replace legal review of your Imprint, Privacy Policy, or DPAs.
