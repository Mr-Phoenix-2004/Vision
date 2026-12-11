# VISION 2.0 — Database-Free, Google-Authenticated, Cloudflare R2 Edition

**One Code. Everything Connected.**
- **Authentication**: Google Identity Services (OAuth 2.0 / OpenID Connect) with server-side ID-token verification (`google-auth-library`) and HTTP-only Secure cookies.
- **Storage & Metadata**: 100% Cloudflare R2 (zero MongoDB, zero SQL/NoSQL database servers, zero local Render disk persistence).
- **Hosting**: Single Render Web Service serving both Express API and VISION 2.0 Purple × Beige frontend on the same domain.

## Cloudflare R2 Object Layout (`vision-data/`)

```text
vision-data/
  users/<GOOGLE_SUB>/
    profile.json
    qr-index.json
    collections.json
  qr-records/<QR_ID>.json
  slug-index/<SLUG>.json
  content-records/<CONTENT_ID>.json
  access-policies/<QR_ID>.json
  scan-analytics/<QR_ID>/<YYYY-MM>.json
  uploaded-files/<CONTENT_ID>/<original-file>
```

All metadata updates use **ETag conditional writes (`If-Match`)** with retry backoff to prevent race conditions.

---

## Google Cloud Console Setup Guide (10 Steps)

1. Open [Google Cloud Console](https://console.cloud.google.com/).
2. Click **Select a project → New Project**, name it `VISION`, and click **Create**.
3. Open **APIs & Services → OAuth consent screen** (or **Google Auth Platform → Branding**).
4. Choose **External** user type, enter App Name (`VISION`), Support Email, and Developer Contact Email, and save.
5. Under **Data Access / Scopes**, ensure `openid`, `email`, and `profile` are included.
6. Open **Clients / Credentials → Create Credentials → OAuth client ID** and choose **Web application**.
7. Under **Authorized JavaScript origins**, add your exact Render domain (for example `https://your-service.onrender.com`) and `http://localhost:10000` for local testing.
8. *(Redirect URIs are not required for Google Identity Services ID-token popup/button flow; only add them if you later add a server-side auth-code redirect.)*
9. Click **Create** and copy your **Client ID** (`...apps.googleusercontent.com`). Never expose any Client Secret in frontend code.
10. Paste the Client ID into Render as `GOOGLE_CLIENT_ID` and redeploy.

---

## Render Deployment Configuration

Connect your GitHub repository to a single **Render Web Service** (uses `render.yaml`) and configure:

```env
NODE_ENV=production
PORT=10000
PUBLIC_BASE_URL=https://YOUR-RENDER-DOMAIN.onrender.com
GOOGLE_CLIENT_ID=YOUR_GOOGLE_CLIENT_ID
SESSION_SECRET=YOUR_RANDOM_64_CHAR_HEX_SECRET
SIGNED_URL_SECRET=YOUR_RANDOM_64_CHAR_DOWNLOAD_SECRET
STORAGE_PROVIDER=r2
S3_BUCKET=vision-content
S3_REGION=auto
S3_ENDPOINT=https://YOUR_ACCOUNT_ID.r2.cloudflarestorage.com
S3_ACCESS_KEY_ID=YOUR_R2_ACCESS_KEY
S3_SECRET_ACCESS_KEY=YOUR_R2_SECRET_KEY
```

Verify deployment at `https://YOUR-RENDER-DOMAIN.onrender.com/api/health`.

---

## Migrating Existing MongoDB Data Safely to Cloudflare R2

Before deleting any old MongoDB Atlas cluster:
```bash
mongoexport --uri="$OLD_MONGODB_URI" --collection=qrcodes --jsonArray --out=export/qrcodes.json
mongoexport --uri="$OLD_MONGODB_URI" --collection=contents --jsonArray --out=export/contents.json
mongoexport --uri="$OLD_MONGODB_URI" --collection=accesspolicies --jsonArray --out=export/accesspolicies.json

node scripts/migrate-mongo-to-r2.js ./export
```
Every existing QR slug and `/v/:slug` destination URL is preserved and verified before completion.

---

## Verification Tests

```bash
npm test
```
