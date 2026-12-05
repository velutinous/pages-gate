<p align="center">
  <img src="https://capsule-render.vercel.app/api?type=waving&color=0:7F5AF0,100:2CB67D&height=180&section=header&text=pages-gate%20%F0%9F%94%90&fontSize=48&fontColor=ffffff&fontAlignY=38" alt="pages-gate" width="100%" />
</p>

<p align="center">
  <b>Password-protect any Cloudflare Pages site with one file.</b><br>
  No Workers to wire up, no Cloudflare Access, no dependencies, no build step.
</p>

<p align="center">
  <a href="https://github.com/velutinous/pages-gate/actions/workflows/test.yml"><img src="https://github.com/velutinous/pages-gate/actions/workflows/test.yml/badge.svg" alt="Tests" /></a>
  <img src="https://img.shields.io/badge/dependencies-0-2CB67D" alt="Zero dependencies" />
  <img src="https://img.shields.io/badge/license-MIT-7F5AF0" alt="MIT license" />
  <a href="https://github.com/velutinous/pages-gate/stargazers"><img src="https://img.shields.io/github/stars/velutinous/pages-gate?color=7F5AF0" alt="Stars" /></a>
</p>

---

## Why

You built a site on Cloudflare Pages and want a password on it: a staging build, a client preview, a members page, a private event. The usual options are heavier than the problem. Cloudflare Access needs Zero Trust set up and an email login per visitor, and client-side "password" scripts ship your content to everyone anyway.

`pages-gate` is a single middleware file. Visitors see a clean login page, type the shared password once, and get a signed cookie. Nothing is served until they do.

## Quick start

**1. Copy the file** into your Pages project:

```bash
mkdir -p functions
curl -o functions/_middleware.js https://raw.githubusercontent.com/velutinous/pages-gate/main/functions/_middleware.js
```

**2. Set the password.** In the Cloudflare dashboard, open your Pages project, go to **Settings → Variables and Secrets**, and add `GATE_PASSWORD` as a secret.

**3. Deploy.** Push as usual. Your whole site is now behind the gate.

To try it locally:

```bash
echo 'GATE_PASSWORD=letmein' > .dev.vars
npx wrangler pages dev .
```

## Options

All configuration is done with environment variables. Only the password is required.

| Variable | Default | What it does |
|---|---|---|
| `GATE_PASSWORD` | *(required)* | The password visitors must enter. |
| `GATE_SECRET` | the password | Key used to sign session cookies. |
| `GATE_TITLE` | `Protected` | Heading shown on the login page. |
| `GATE_HOURS` | `168` | How long a session lasts, in hours. |
| `GATE_PUBLIC` | *(none)* | Comma-separated path prefixes that stay public, such as `/robots.txt,/assets/`. |
| `GATE_ACCENT` | `#7F5AF0` | Accent color of the login page. |

Send visitors to `/__gate/logout` to log them out.

### Protect only part of a site

Pages middleware applies to the folder it lives in. To gate only `/members`, put the file at `functions/members/_middleware.js` instead.

## How it works

- On a correct password, the server sets a cookie holding an expiry time and an HMAC-SHA256 signature of it. No database, KV or session store is needed.
- Every request checks that signature with the Web Crypto API before any content is served.
- The cookie is `HttpOnly`, `Secure` and `SameSite=Lax`, so page scripts can't read it.
- Changing the password (or `GATE_SECRET`) invalidates every existing session at once.
- Password and signature checks use constant-time comparison, wrong guesses are delayed, and the after-login redirect only accepts paths on your own site.
- Gated responses are sent with `Cache-Control: private, no-store` so they don't end up in shared caches.
- If `GATE_PASSWORD` is missing, the site fails closed with an error instead of serving content.

## What it is not

This is a shared-password gate, which is the right size for previews, small communities and private pages. It has no user accounts, and its only brute-force protection is a delay on wrong guesses, so pick a long password and add a [Cloudflare rate limiting rule](https://developers.cloudflare.com/waf/rate-limiting-rules/) on `/__gate/login` for anything that matters. Don't use it to protect payment data or anything regulated.

## Development

```bash
npm test
```

The tests run on Node's built-in test runner with no dependencies. They cover login, forged and expired cookies, public paths, open-redirect attempts and HTML escaping.

## License

[MIT](LICENSE). If this saved you some time, a ⭐ helps other people find it.
