const crypto = require('node:crypto')

class HttpError extends Error {
  constructor(status, message) {
    super(message)
    this.status = status
    this.expose = true
  }
}

function isShopDomain(shop) {
  return typeof shop === 'string'
    && /^[a-zA-Z0-9][a-zA-Z0-9-]*\.myshopify\.com$/.test(shop)
}

function getShopifyConfig() {
  const { SHOPIFY_API_KEY: apiKey, SHOPIFY_API_SECRET: apiSecret, APP_URL: appUrl } = process.env
  const missing = [
    ['SHOPIFY_API_KEY', apiKey],
    ['SHOPIFY_API_SECRET', apiSecret],
    ['APP_URL', appUrl],
  ].filter(([, value]) => !value?.trim()).map(([key]) => key)

  if (missing.length) {
    throw new HttpError(503, `Shopify integration is not configured. Set: ${missing.join(', ')}.`)
  }

  let parsedAppUrl
  try {
    parsedAppUrl = new URL(appUrl)
  } catch {
    throw new HttpError(503, 'APP_URL must be an absolute URL.')
  }

  const isLocalHttp = parsedAppUrl.protocol === 'http:' && parsedAppUrl.hostname === 'localhost'
  if ((!isLocalHttp && parsedAppUrl.protocol !== 'https:')
    || parsedAppUrl.username || parsedAppUrl.password || parsedAppUrl.pathname !== '/'
    || parsedAppUrl.search || parsedAppUrl.hash) {
    throw new HttpError(503, 'APP_URL must be an HTTPS origin, or an HTTP localhost origin for development.')
  }

  const frontendUrl = process.env.FRONTEND_URL || 'http://localhost:5173'
  let parsedFrontendUrl
  try {
    parsedFrontendUrl = new URL(frontendUrl)
  } catch {
    throw new HttpError(503, 'FRONTEND_URL must be an absolute URL.')
  }
  const isLocalFrontend = parsedFrontendUrl.protocol === 'http:' && parsedFrontendUrl.hostname === 'localhost'
  if ((!isLocalFrontend && parsedFrontendUrl.protocol !== 'https:')
    || parsedFrontendUrl.username || parsedFrontendUrl.password || parsedFrontendUrl.pathname !== '/'
    || parsedFrontendUrl.search || parsedFrontendUrl.hash) {
    throw new HttpError(503, 'FRONTEND_URL must be an HTTPS origin, or an HTTP localhost origin for development.')
  }

  return {
    apiKey,
    apiSecret,
    appUrl: parsedAppUrl.origin,
    frontendUrl: parsedFrontendUrl.origin,
    scopes: process.env.SHOPIFY_SCOPES || 'read_products,write_products',
    apiVersion: process.env.SHOPIFY_API_VERSION || '2026-10',
  }
}

function safeEqualHex(expected, actual) {
  if (typeof actual !== 'string' || !/^[a-f0-9]+$/i.test(actual)) return false
  const expectedBuffer = Buffer.from(expected, 'hex')
  const actualBuffer = Buffer.from(actual, 'hex')
  return expectedBuffer.length === actualBuffer.length
    && crypto.timingSafeEqual(expectedBuffer, actualBuffer)
}

function verifyShopifyHmac(searchParams, secret, signatureKey = 'hmac') {
  const entries = [...searchParams.entries()]
    .filter(([key]) => key !== signatureKey && key !== 'signature')
    .sort(([left], [right]) => left.localeCompare(right))
  const message = entries.map(([key, value]) => `${key}=${value}`).join('&')
  const digest = crypto.createHmac('sha256', secret).update(message).digest('hex')
  return safeEqualHex(digest, searchParams.get(signatureKey))
}

function encryptAccessToken(token) {
  const secret = process.env.SECRETE_KEY
  if (!secret) throw new HttpError(503, 'SECRETE_KEY is required to encrypt Shopify access tokens.')

  const key = crypto.scryptSync(secret, 'quotekit-shopify-token-v1', 32)
  const iv = crypto.randomBytes(12)
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv)
  const ciphertext = Buffer.concat([cipher.update(token, 'utf8'), cipher.final()])
  return ['v1', iv.toString('base64url'), cipher.getAuthTag().toString('base64url'), ciphertext.toString('base64url')].join('.')
}

function decryptAccessToken(encryptedToken) {
  const secret = process.env.SECRETE_KEY
  if (!secret) throw new HttpError(503, 'SECRETE_KEY is required to decrypt Shopify access tokens.')

  const [version, ivValue, tagValue, ciphertextValue] = encryptedToken.split('.')
  if (version !== 'v1' || !ivValue || !tagValue || !ciphertextValue) {
    throw new Error('Stored Shopify access token has an unsupported format.')
  }

  const key = crypto.scryptSync(secret, 'quotekit-shopify-token-v1', 32)
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, Buffer.from(ivValue, 'base64url'))
  decipher.setAuthTag(Buffer.from(tagValue, 'base64url'))
  return Buffer.concat([
    decipher.update(Buffer.from(ciphertextValue, 'base64url')),
    decipher.final(),
  ]).toString('utf8')
}

async function shopifyGraphql(shop, accessToken, query, variables = {}) {
  const { apiVersion } = getShopifyConfig()
  let response
  try {
    response = await fetch(`https://${shop}/admin/api/${apiVersion}/graphql.json`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Shopify-Access-Token': accessToken,
      },
      body: JSON.stringify({ query, variables }),
      signal: AbortSignal.timeout(15000),
    })
  } catch (error) {
    throw new HttpError(502, `Unable to reach Shopify: ${error.message}`)
  }

  const payload = await response.json().catch(() => null)
  if (!response.ok || payload?.errors?.length) {
    const shopifyMessage = payload?.errors?.map((error) => error.message).join('; ')
    console.error('Shopify Admin API request failed:', response.status, shopifyMessage || response.statusText)
    throw new HttpError(502, 'Shopify could not complete the request. Check the app permissions and try again.')
  }

  return payload.data
}

function createSessionToken() {
  const token = crypto.randomBytes(32).toString('base64url')
  const tokenHash = crypto.createHash('sha256').update(token).digest('hex')
  return { token, tokenHash }
}

function hashSessionToken(token) {
  return crypto.createHash('sha256').update(token).digest('hex')
}

function verifyAdminSessionToken(token) {
  const { apiKey, apiSecret } = getShopifyConfig()
  const parts = token.split('.')
  if (parts.length !== 3) throw new HttpError(401, 'Shopify admin session token is invalid.')

  let header
  let claims
  try {
    header = JSON.parse(Buffer.from(parts[0], 'base64url').toString('utf8'))
    claims = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'))
  } catch {
    throw new HttpError(401, 'Shopify admin session token is invalid.')
  }
  if (!header || typeof header !== 'object' || Array.isArray(header) || header.alg !== 'HS256') {
    throw new HttpError(401, 'Shopify admin session token uses an unsupported algorithm.')
  }

  const expectedSignature = crypto.createHmac('sha256', apiSecret)
    .update(`${parts[0]}.${parts[1]}`).digest()
  const actualSignature = Buffer.from(parts[2], 'base64url')
  if (actualSignature.length !== expectedSignature.length
    || !crypto.timingSafeEqual(expectedSignature, actualSignature)) {
    throw new HttpError(401, 'Shopify admin session token signature is invalid.')
  }
  const now = Math.floor(Date.now() / 1000)
  const audiences = Array.isArray(claims.aud) ? claims.aud : [claims.aud]
  if (!audiences.includes(apiKey) || !Number.isInteger(claims.exp) || claims.exp <= now
    || (Number.isInteger(claims.nbf) && claims.nbf > now)) {
    throw new HttpError(401, 'Shopify admin session token has expired or is not intended for this app.')
  }

  let shop
  try {
    const destination = new URL(claims.dest)
    if (destination.protocol !== 'https:' || !isShopDomain(destination.hostname)) {
      throw new Error('Invalid store destination.')
    }
    shop = destination.hostname
    if (claims.iss !== `${destination.origin}/admin`) throw new Error('Invalid token issuer.')
  } catch {
    throw new HttpError(401, 'Shopify admin session token has an invalid store destination.')
  }
  return shop
}

module.exports = {
  HttpError,
  createSessionToken,
  decryptAccessToken,
  encryptAccessToken,
  getShopifyConfig,
  hashSessionToken,
  isShopDomain,
  shopifyGraphql,
  verifyAdminSessionToken,
  verifyShopifyHmac,
}
