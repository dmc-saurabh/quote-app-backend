# QuoteKit API

The API handles Shopify installation, embedded-admin authentication, product metafields, settings, storefront quote requests, PDF generation, and Shopify privacy/uninstall webhooks.

## Local configuration

1. Copy `.env.example` to `.env`. Set `MONGODB_URI`, a strong private `SECRETE_KEY`, and the Shopify app client ID/secret.
2. Set `APP_URL` to the public HTTPS origin used for both the Shopify app URL and OAuth callback. In this deployment, use `https://quote-app-frontend-gamma.vercel.app`; `frontend/vercel.json` forwards `/auth/*` requests to the Render API. The Shopify app proxy continues to point directly to the Render backend. For embedded local development, expose both frontend and backend through trusted HTTPS tunnels.
3. Set `FRONTEND_URL` to the frontend origin and include it in `ALLOW_ORIGINS`.
4. Run `npm install`, then `npm run dev`. The API listens on `PORT` (default `5000`).
5. Check `GET /api/health`. It reports an unavailable status until MongoDB is connected.

`SECRETE_KEY` retains the spelling used by this project and encrypts stored Shopify offline access tokens. Do not commit `.env`; the checked-in `.env.example` contains placeholders only.

## Shopify app setup

Use the same Shopify client ID in `SHOPIFY_API_KEY` and `VITE_SHOPIFY_API_KEY`; keep `SHOPIFY_API_SECRET` backend-only. Configure both the app URL and callback on the Vercel host; the callback is `{APP_URL}/auth/shopify/callback`. Add the frontend origin to CORS and update the client ID in the root `shopify.app.toml`. The app needs `read_products,write_products`.

The install callback creates or updates the public-readable `quote_app.quote_enabled` product metafield definition. The dashboard reads Shopify products and saves quote switches directly to that metafield.

## Quote flow

Install the theme app extension and add the QuoteKit product block and cart block through the Shopify theme editor. The product block adds an enabled item to the cart. The cart block collects a shopper's name, email, and optional company, then POSTs cart variant IDs and quantities to the Shopify app proxy. The API re-reads current prices and metafield eligibility from Shopify, saves the quote, and returns a PDF.

Admin endpoints use Shopify App Bridge session tokens (or the short-lived HttpOnly session cookie for local non-embedded development). The app proxy uses Shopify's signed request parameters. Uninstall and Shopify privacy webhooks are signature-verified.

Run `npm test` for unit coverage of signing, token encryption, quote validation, and PDF output.
