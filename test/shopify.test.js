const assert = require('node:assert/strict')
const crypto = require('node:crypto')
const test = require('node:test')

process.env.SHOPIFY_API_KEY = 'test-client-id'
process.env.SHOPIFY_API_SECRET = 'test-client-secret'
process.env.APP_URL = 'http://localhost:5000'
process.env.SECRETE_KEY = 'test-encryption-secret'

const {
  decryptAccessToken,
  encryptAccessToken,
  getShopifyConfig,
  isShopDomain,
  verifyAdminSessionToken,
  verifyShopifyHmac,
} = require('../configs/shopify')
const { createQuotePdf, validateQuoteInput } = require('../routes/api')

test('accepts Shopify hosted store domains and rejects lookalikes', () => {
  assert.equal(isShopDomain('example-shop.myshopify.com'), true)
  assert.equal(isShopDomain('not-shopify.com'), false)
  assert.equal(isShopDomain('example.myshopify.com.attacker.test'), false)
  assert.equal(isShopDomain('https://example.myshopify.com'), false)
})

test('verifies Shopify OAuth HMAC while excluding signature fields', () => {
  const params = new URLSearchParams({ shop: 'example.myshopify.com', timestamp: '123', code: 'code-value' })
  const message = [...params.entries()]
    .sort(([left], [right]) => left.localeCompare(right))
    .map(([key, value]) => `${key}=${value}`)
    .join('&')
  params.set('hmac', crypto.createHmac('sha256', process.env.SHOPIFY_API_SECRET).update(message).digest('hex'))
  assert.equal(verifyShopifyHmac(params, process.env.SHOPIFY_API_SECRET), true)
  params.set('shop', 'another.myshopify.com')
  assert.equal(verifyShopifyHmac(params, process.env.SHOPIFY_API_SECRET), false)
})

test('verifies Shopify app-proxy signatures and rejects expired or forged signatures', () => {
  const params = new URLSearchParams({
    shop: 'example.myshopify.com',
    timestamp: String(Math.floor(Date.now() / 1000)),
  })
  const message = [...params.entries()]
    .sort(([left], [right]) => left.localeCompare(right))
    .map(([key, value]) => `${key}=${value}`)
    .join('&')
  params.set('signature', crypto.createHmac('sha256', process.env.SHOPIFY_API_SECRET).update(message).digest('hex'))
  assert.equal(verifyShopifyHmac(params, process.env.SHOPIFY_API_SECRET, 'signature'), true)
  params.set('shop', 'forged.myshopify.com')
  assert.equal(verifyShopifyHmac(params, process.env.SHOPIFY_API_SECRET, 'signature'), false)
})

test('rejects invalid backend APP_URL protocols', () => {
  const originalAppUrl = process.env.APP_URL
  process.env.APP_URL = 'ftp://localhost:5000'
  assert.throws(() => getShopifyConfig(), /APP_URL/)
  process.env.APP_URL = originalAppUrl
})

test('encrypts Shopify offline tokens with authenticated encryption', () => {
  const encrypted = encryptAccessToken('shpat-example-token')
  assert.notEqual(encrypted, 'shpat-example-token')
  assert.equal(decryptAccessToken(encrypted), 'shpat-example-token')

  const parts = encrypted.split('.')
  parts[3] = Buffer.from('tampered').toString('base64url')
  assert.throws(() => decryptAccessToken(parts.join('.')))
})

test('verifies Shopify embedded admin session JWTs against the app and shop', () => {
  const now = Math.floor(Date.now() / 1000)
  const encode = (value) => Buffer.from(JSON.stringify(value)).toString('base64url')
  const header = encode({ alg: 'HS256', typ: 'JWT' })
  const claims = encode({
    aud: process.env.SHOPIFY_API_KEY,
    dest: 'https://example.myshopify.com',
    iss: 'https://example.myshopify.com/admin',
    exp: now + 60,
    nbf: now - 1,
  })
  const signature = crypto.createHmac('sha256', process.env.SHOPIFY_API_SECRET)
    .update(`${header}.${claims}`).digest('base64url')
  const token = `${header}.${claims}.${signature}`

  assert.equal(verifyAdminSessionToken(token), 'example.myshopify.com')
  assert.throws(() => verifyAdminSessionToken(`${header}.${claims}.invalid`), /signature/)
})

test('validates quote customer details, cart IDs, and quantities', () => {
  const quote = validateQuoteInput({
    customer: { name: '  Alex Example ', email: 'alex@example.com', company: ' Example Co ' },
    items: [
      { variantId: 'gid://shopify/ProductVariant/123', quantity: 2 },
      { variantId: 'gid://shopify/ProductVariant/123', quantity: 1 },
    ],
  })
  assert.deepEqual(quote.customer, { name: 'Alex Example', email: 'alex@example.com', company: 'Example Co' })
  assert.deepEqual(quote.items, [{ variantId: 'gid://shopify/ProductVariant/123', quantity: 3 }])
  assert.throws(() => validateQuoteInput({ customer: { name: 'Alex', email: 'invalid' }, items: [] }), /email address/)
  assert.throws(() => validateQuoteInput({
    customer: { name: 'Alex', email: 'alex@example.com' },
    items: [{ variantId: '123', quantity: 1 }],
  }), /invalid product variant/)
})

test('generates a downloadable PDF with quote and product details', async () => {
  const pdf = await createQuotePdf({
    quoteNumber: 'Q-TEST-1',
    createdAt: new Date('2026-01-02T00:00:00.000Z'),
    customer: { name: 'Alex Example', email: 'alex@example.com', company: '' },
    items: [{
      productTitle: 'Linen shirt',
      variantTitle: 'Blue',
      quantity: 2,
      unitPrice: 12.5,
    }],
    subtotal: 25,
    currencyCode: 'USD',
  }, { customerDetails: true, prices: true })

  assert.equal(pdf.subarray(0, 5).toString(), '%PDF-')
  assert.ok(pdf.length > 500)
})
