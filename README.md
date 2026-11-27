# QuoteKit API

The API handles Shopify installation, embedded-admin authentication, product metafields, settings, storefront quote requests, PDF generation, and Shopify privacy/uninstall webhooks.

## Local configuration

1. Copy `.env.example` to `.env`. Set `MONGODB_URI`, a strong private `SECRETE_KEY`, and the Shopify app client ID/secret.
2. Set `APP_URL` to the public HTTPS frontend origin used for both the Shopify app URL and OAuth callback. In this deployment, use `https://quote-app-frontend-gamma.vercel.app`; `frontend/vercel.json` forwards `/auth/*` requests to the Render API. The Shopify app proxy continues to point directly to the Render backend. For local OAuth, expose the Vite frontend through a trusted HTTPS tunnel, set `APP_URL` to that tunnel origin, and allow `{APP_URL}/auth/shopify/callback` in Shopify. Vite forwards `/auth/*` to the local backend at `http://localhost:5000`.
3. Set `FRONTEND_URL` to the frontend origin and include it in `ALLOW_ORIGINS`.
4. Run `npm install`, then `npm run dev`. The API listens on `PORT` (default `5000`).
5. Check `GET /api/health`. It reports an unavailable status until MongoDB is connected.

`SECRETE_KEY` retains the spelling used by this project and encrypts stored Shopify offline access tokens. Do not commit `.env`; the checked-in `.env.example` contains placeholders only.

## Shopify app setup

Create/select the app in the Shopify Dev Dashboard and configure its app URL and allowed redirect URL there. For this deployment, the app URL is `https://quote-app-frontend-gamma.vercel.app` and the redirect URL is `https://quote-app-frontend-gamma.vercel.app/auth/shopify/callback`; the callback is `{APP_URL}/auth/shopify/callback`. The app needs `read_products,write_products`.

Use the same Shopify app Client ID for backend `SHOPIFY_API_KEY` and frontend `VITE_SHOPIFY_API_KEY`. Keep `SHOPIFY_API_SECRET` backend-only. Set `FRONTEND_URL` to the frontend origin and include it in `ALLOW_ORIGINS`. The Vercel rewrite forwards `/auth/*` requests to this API, so Shopify redirects to the Vercel host rather than the Render host.

The Shopify CLI is not needed to run OAuth or connect stores. The root `shopify.app.toml` is only used when managing app configuration with Shopify CLI; keep it consistent with the Dashboard if you use it. Shopify CLI is needed to deploy the theme app extension. Configure the app proxy and webhook subscriptions in Shopify as specified by the root manifest.

The install callback creates or updates the public-readable `quote_app.quote_enabled` product metafield definition. The dashboard reads Shopify products and saves quote switches directly to that metafield.

## Quote flow

Install the theme app extension and add the QuoteKit product block and cart block through the Shopify theme editor. The product block adds an enabled item to the cart. The cart block collects a shopper's name, email, and optional company, then POSTs cart variant IDs and quantities to the Shopify app proxy. The API re-reads current prices and metafield eligibility from Shopify, saves the quote, and returns a PDF.

Admin endpoints use Shopify App Bridge session tokens (or the short-lived HttpOnly session cookie for local non-embedded development). The app proxy uses Shopify's signed request parameters. Uninstall and Shopify privacy webhooks are signature-verified.

Run `npm test` for unit coverage of signing, token encryption, quote validation, and PDF output.
