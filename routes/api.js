const crypto = require('node:crypto')
const express = require('express')
const PDFDocument = require('pdfkit')
const AdminSession = require('../models/AdminSession')
const Quote = require('../models/Quote')
const Shop = require('../models/Shop')
const {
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
} = require('../configs/shopify')

const router = express.Router()
const SESSION_COOKIE = 'quote_admin_session'
const SESSION_LIFETIME_MS = 7 * 24 * 60 * 60 * 1000
const settingsKeys = ['customerDetails', 'prices']
const PRODUCT_QUERY = `query Products($after: String) {
  products(first: 250, after: $after, sortKey: TITLE) {
    nodes {
      id title handle productType
      featuredImage { url altText }
      variants(first: 1) { nodes { price } }
      metafield(namespace: "quote_app", key: "quote_enabled") { value }
    }
    pageInfo { hasNextPage endCursor }
  }
}`
const QUOTE_VARIANTS_QUERY = `query QuoteVariants($ids: [ID!]!) {
  nodes(ids: $ids) {
    ... on ProductVariant {
      id title price
      product {
        id title
        metafield(namespace: "quote_app", key: "quote_enabled") { value }
      }
    }
  }
  shop { currencyCode }
}`

function getSearchParams(req) {
  return new URL(req.originalUrl, 'http://localhost').searchParams
}

function parseCookies(req) {
  return Object.fromEntries((req.headers.cookie || '').split(';').filter(Boolean).map((part) => {
    const separator = part.indexOf('=')
    if (separator <= 0) return null
    return [part.slice(0, separator).trim(), part.slice(separator + 1).trim()]
  }).filter(Boolean))
}

function cookieOptions(maxAge) {
  let secure = false
  try {
    secure = new URL(process.env.APP_URL).protocol === 'https:'
  } catch {
    secure = process.env.NODE_ENV === 'production'
  }
  const sameSite = secure ? 'None' : 'Lax'
  const name = secure ? `__Host-${SESSION_COOKIE}` : SESSION_COOKIE
  return { name, header: `${name}=; Path=/; HttpOnly; SameSite=${sameSite}; Max-Age=${maxAge}${secure ? '; Secure' : ''}` }
}

function setSessionCookie(res, token) {
  const { name } = cookieOptions(0)
  const secure = name.startsWith('__Host-')
  const sameSite = secure ? 'None' : 'Lax'
  res.setHeader('Set-Cookie', `${name}=${encodeURIComponent(token)}; Path=/; HttpOnly; SameSite=${sameSite}; Max-Age=${Math.floor(SESSION_LIFETIME_MS / 1000)}${secure ? '; Secure' : ''}`)
}

function clearSessionCookie(res) {
  res.setHeader('Set-Cookie', cookieOptions(0).header)
}

function stateCookieName() {
  let secure = process.env.NODE_ENV === 'production'
  try {
    secure = new URL(process.env.APP_URL).protocol === 'https:'
  } catch {
    // Keep the cookie usable during local setup before APP_URL is configured.
  }
  return secure ? '__Host-quote_oauth_state' : 'quote_oauth_state'
}

function setOAuthStateCookie(res, state) {
  let secure = process.env.NODE_ENV === 'production'
  try {
    secure = new URL(process.env.APP_URL).protocol === 'https:'
  } catch {
    // Keep the cookie usable during local setup before APP_URL is configured.
  }
  res.setHeader('Set-Cookie', `${stateCookieName()}=${state}; Path=/; HttpOnly; SameSite=Lax; Max-Age=600${secure ? '; Secure' : ''}`)
}

function clearOAuthStateCookie(res) {
  const secure = stateCookieName().startsWith('__Host-')
  res.append('Set-Cookie', `${stateCookieName()}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0${secure ? '; Secure' : ''}`)
}

function requireShopifyHmac(req, signatureKey = 'hmac') {
  const { apiSecret } = getShopifyConfig()
  if (!verifyShopifyHmac(getSearchParams(req), apiSecret, signatureKey)) {
    throw new HttpError(401, 'Shopify request signature is invalid.')
  }
}

function verifyWebhookRequest(req) {
  const secret = process.env.SHOPIFY_API_SECRET
  if (!secret) throw new HttpError(503, 'Shopify webhook signing is not configured.')
  const hmac = req.get('x-shopify-hmac-sha256')
  const expected = crypto.createHmac('sha256', secret).update(req.rawBody || Buffer.alloc(0)).digest('base64')
  const actualBuffer = Buffer.from(hmac || '')
  const expectedBuffer = Buffer.from(expected)
  if (actualBuffer.length !== expectedBuffer.length || !crypto.timingSafeEqual(actualBuffer, expectedBuffer)) {
    throw new HttpError(401, 'Shopify webhook signature is invalid.')
  }

  const shopDomain = String(req.get('x-shopify-shop-domain') || req.body?.shop_domain || '').toLowerCase()
  if (!isShopDomain(shopDomain)) throw new HttpError(400, 'Shopify webhook shop domain is invalid.')
  return shopDomain
}

async function requireAdmin(req, res, next) {
  try {
    const authorization = req.get('authorization')
    if (authorization) {
      if (!authorization.toLowerCase().startsWith('bearer ')) {
        throw new HttpError(401, 'Shopify admin authorization is invalid.')
      }
      const shopDomain = verifyAdminSessionToken(authorization.slice(7).trim())
      const shop = await Shop.findOne({ shop: shopDomain }).select('+accessToken')
      if (!shop) throw new HttpError(401, 'This Shopify store is not installed.')
      req.shop = shop
      req.shopAccessToken = decryptAccessToken(shop.accessToken)
      return next()
    }

    const { name } = cookieOptions(0)
    const token = parseCookies(req)[name]
    if (!token) throw new HttpError(401, 'Connect your Shopify store to continue.')

    const session = await AdminSession.findOne({
      tokenHash: hashSessionToken(token),
      expiresAt: { $gt: new Date() },
    })
    if (!session) throw new HttpError(401, 'Your Shopify session has expired. Connect your store again.')

    const shop = await Shop.findOne({ shop: session.shop }).select('+accessToken')
    if (!shop) throw new HttpError(401, 'This Shopify store is no longer connected.')

    req.shop = shop
    req.shopAccessToken = decryptAccessToken(shop.accessToken)
    req.adminSession = session
    next()
  } catch (error) {
    next(error)
  }
}

function validateProductId(productId) {
  if (typeof productId !== 'string' || !/^gid:\/\/shopify\/Product\/\d+$/.test(productId)) {
    throw new HttpError(400, 'A valid Shopify product ID is required.')
  }
}

function validateShopifyProxyTimestamp(params) {
  const timestamp = Number(params.get('timestamp'))
  if (!Number.isInteger(timestamp) || Math.abs(Date.now() / 1000 - timestamp) > 5 * 60) {
    throw new HttpError(401, 'Shopify proxy request has expired.')
  }
}

function cleanText(value, label, maxLength, required = false) {
  if (typeof value !== 'string') {
    if (required) throw new HttpError(400, `${label} is required.`)
    return ''
  }
  const clean = value.trim().replace(/[\u0000-\u001f\u007f]/g, '').slice(0, maxLength)
  if (required && !clean) throw new HttpError(400, `${label} is required.`)
  return clean
}

function validateQuoteInput(body) {
  if (!body || typeof body !== 'object' || Array.isArray(body)) {
    throw new HttpError(400, 'Quote details must be sent as a JSON object.')
  }
  const customer = {
    name: cleanText(body.customer?.name, 'Customer name', 120, true),
    email: cleanText(body.customer?.email, 'Customer email', 254, true).toLowerCase(),
    company: cleanText(body.customer?.company, 'Company', 120),
  }
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(customer.email)) {
    throw new HttpError(400, 'Enter a valid email address.')
  }
  if (!Array.isArray(body.items) || body.items.length < 1 || body.items.length > 50) {
    throw new HttpError(400, 'A quote must contain between 1 and 50 cart items.')
  }
  const items = body.items.map((item) => {
    if (!item || typeof item.variantId !== 'string' || !/^gid:\/\/shopify\/ProductVariant\/\d+$/.test(item.variantId)) {
      throw new HttpError(400, 'The cart contains an invalid product variant.')
    }
    const quantity = Number(item.quantity)
    if (!Number.isInteger(quantity) || quantity < 1 || quantity > 100) {
      throw new HttpError(400, 'Each item quantity must be between 1 and 100.')
    }
    return { variantId: item.variantId, quantity }
  })

  const uniqueItems = new Map()
  for (const item of items) {
    uniqueItems.set(item.variantId, (uniqueItems.get(item.variantId) || 0) + item.quantity)
  }
  if ([...uniqueItems.values()].some((quantity) => quantity > 100)) {
    throw new HttpError(400, 'Combined product quantities cannot exceed 100.')
  }
  return { customer, items: [...uniqueItems].map(([variantId, quantity]) => ({ variantId, quantity })) }
}

async function createQuotePdf(quote, settings) {
  const doc = new PDFDocument({ size: 'A4', margin: 52, info: { Title: `Quote ${quote.quoteNumber}`, Author: 'QuoteKit' } })
  const chunks = []
  doc.on('data', (chunk) => chunks.push(chunk))
  const finished = new Promise((resolve, reject) => {
    doc.on('end', () => resolve(Buffer.concat(chunks)))
    doc.on('error', reject)
  })

  doc.fontSize(11).fillColor('#6d4df5').text('QUOTEKIT', { characterSpacing: 1.5 })
  doc.moveDown(0.7).fontSize(26).fillColor('#24242d').text('Quotation')
  doc.moveDown(0.3).fontSize(10).fillColor('#777782').text(`Quote number: ${quote.quoteNumber}`)
  doc.text(`Date: ${quote.createdAt.toISOString().slice(0, 10)}`)

  if (settings.customerDetails) {
    doc.moveDown(1.5).fontSize(12).fillColor('#24242d').text('Prepared for')
    doc.moveDown(0.35).fontSize(10).fillColor('#55555f').text(quote.customer.name)
    doc.text(quote.customer.email)
    if (quote.customer.company) doc.text(quote.customer.company)
  }

  doc.moveDown(1.6)
  const tableTop = doc.y
  doc.fontSize(9).fillColor('#777782')
  doc.text('PRODUCT', 52, tableTop, { width: 250 })
  doc.text('QTY', 320, tableTop, { width: 40, align: 'right' })
  if (settings.prices) {
    doc.text('UNIT PRICE', 370, tableTop, { width: 80, align: 'right' })
    doc.text('TOTAL', 460, tableTop, { width: 82, align: 'right' })
  }
  doc.moveTo(52, tableTop + 17).lineTo(543, tableTop + 17).strokeColor('#e8e7ed').stroke()

  let rowY = tableTop + 29
  for (const item of quote.items) {
    const label = item.variantTitle && item.variantTitle !== 'Default Title'
      ? `${item.productTitle} — ${item.variantTitle}`
      : item.productTitle
    const textHeight = doc.heightOfString(label, { width: 250 })
    if (rowY + textHeight > doc.page.height - doc.page.margins.bottom) {
      doc.addPage()
      rowY = 52
    }
    doc.fontSize(9).fillColor('#42424b').text(label, 52, rowY, { width: 250 })
    doc.text(String(item.quantity), 320, rowY, { width: 40, align: 'right' })
    if (settings.prices) {
      doc.text(formatMoney(item.unitPrice, quote.currencyCode), 370, rowY, { width: 80, align: 'right' })
      doc.text(formatMoney(item.unitPrice * item.quantity, quote.currencyCode), 460, rowY, { width: 82, align: 'right' })
    }
    rowY += Math.max(28, textHeight + 12)
  }

  if (settings.prices) {
    if (rowY + 45 > doc.page.height - doc.page.margins.bottom) {
      doc.addPage()
      rowY = 52
    }
    doc.moveTo(350, rowY).lineTo(543, rowY).strokeColor('#e8e7ed').stroke()
    doc.moveDown(0.7).fontSize(11).fillColor('#24242d')
      .text(`Subtotal: ${formatMoney(quote.subtotal, quote.currencyCode)}`, 350, rowY + 10, { width: 193, align: 'right' })
  }
  doc.moveDown(2).fontSize(8).fillColor('#9999a3')
    .text('This quote is an estimate and is not an order or an offer to sell.', 52, Math.min(doc.y + 24, 780), { align: 'center' })
  doc.end()
  return finished
}

function formatMoney(amount, currencyCode) {
  return new Intl.NumberFormat('en', { style: 'currency', currency: currencyCode }).format(amount)
}

async function ensureQuoteMetafieldDefinition(shop, accessToken) {
  const definitionQuery = `query QuoteMetafieldDefinition {
    metafieldDefinitions(first: 1, ownerType: PRODUCT, namespace: "quote_app", key: "quote_enabled") {
      nodes { id access { storefront } }
    }
  }`
  const existing = await shopifyGraphql(shop, accessToken, definitionQuery)
  const definition = existing?.metafieldDefinitions?.nodes?.[0]
  if (definition?.access?.storefront === 'PUBLIC_READ') return

  const mutation = definition
    ? `mutation UpdateQuoteMetafieldDefinition($definition: MetafieldDefinitionUpdateInput!) {
        metafieldDefinitionUpdate(definition: $definition) {
          updatedDefinition { id }
          userErrors { field message }
        }
      }`
    : `mutation CreateQuoteMetafieldDefinition($definition: MetafieldDefinitionInput!) {
        metafieldDefinitionCreate(definition: $definition) {
          createdDefinition { id }
          userErrors { field message }
        }
      }`
  const input = {
    name: 'Enable quote download',
    namespace: 'quote_app',
    key: 'quote_enabled',
    type: 'boolean',
    ownerType: 'PRODUCT',
    access: { storefront: 'PUBLIC_READ' },
  }
  const variables = definition
    ? { definition: { id: definition.id, access: input.access } }
    : { definition: input }
  const result = await shopifyGraphql(shop, accessToken, mutation, variables)
  const userErrors = result?.metafieldDefinitionCreate?.userErrors
    || result?.metafieldDefinitionUpdate?.userErrors
    || []
  if (userErrors.length) {
    console.error('Unable to configure the quote metafield definition:', userErrors.map((error) => error.message).join('; '))
    throw new HttpError(502, 'Shopify could not set up the public product quote metafield.')
  }
}

router.get('/auth/shopify', (req, res, next) => {
  try {
    const config = getShopifyConfig()
    const shop = String(req.query.shop || '').toLowerCase()
    if (!isShopDomain(shop)) throw new HttpError(400, 'Enter your myshopify.com store domain.')

    const state = crypto.randomBytes(24).toString('hex')
    setOAuthStateCookie(res, state)
    const authorizeUrl = new URL(`https://${shop}/admin/oauth/authorize`)
    authorizeUrl.searchParams.set('client_id', config.apiKey)
    authorizeUrl.searchParams.set('scope', config.scopes)
    authorizeUrl.searchParams.set('redirect_uri', `${config.appUrl}/auth/shopify/callback`)
    authorizeUrl.searchParams.set('state', state)
    if (typeof req.query.host === 'string') authorizeUrl.searchParams.set('host', req.query.host)
    res.redirect(authorizeUrl.toString())
  } catch (error) {
    next(error)
  }
})

router.get('/auth/shopify/callback', async (req, res, next) => {
  try {
    const config = getShopifyConfig()
    const params = getSearchParams(req)
    const shopDomain = (params.get('shop') || '').toLowerCase()
    if (!isShopDomain(shopDomain)) throw new HttpError(400, 'Shopify returned an invalid store domain.')
    requireShopifyHmac(req)

    const cookies = parseCookies(req)
    const receivedState = params.get('state')
    const savedState = cookies[stateCookieName()]
    clearOAuthStateCookie(res)
    const receivedStateBuffer = Buffer.from(receivedState || '')
    const savedStateBuffer = Buffer.from(savedState || '')
    if (!receivedState || !savedState || receivedStateBuffer.length !== savedStateBuffer.length
      || !crypto.timingSafeEqual(receivedStateBuffer, savedStateBuffer)) {
      throw new HttpError(403, 'Shopify authorization state did not match. Please try connecting again.')
    }

    const tokenResponse = await fetch(`https://${shopDomain}/admin/oauth/access_token`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        client_id: config.apiKey,
        client_secret: config.apiSecret,
        code: params.get('code'),
      }),
      signal: AbortSignal.timeout(15000),
    })
    const tokenData = await tokenResponse.json().catch(() => null)
    if (!tokenResponse.ok || typeof tokenData?.access_token !== 'string') {
      throw new HttpError(502, 'Shopify could not authorize this app installation.')
    }

    await ensureQuoteMetafieldDefinition(shopDomain, tokenData.access_token)
    const shopData = await shopifyGraphql(shopDomain, tokenData.access_token, `query StoreDetails {
      shop { name myshopifyDomain currencyCode }
    }`)
    const shopDetails = shopData?.shop
    const shopRecord = await Shop.findOneAndUpdate(
      { shop: shopDomain },
      {
        $set: {
          accessToken: encryptAccessToken(tokenData.access_token),
          name: shopDetails?.name || shopDomain,
          currencyCode: shopDetails?.currencyCode || 'USD',
          installedAt: new Date(),
        },
        $setOnInsert: { settings: { customerDetails: true, prices: true } },
      },
      { upsert: true, new: true, runValidators: true },
    )
    const { token, tokenHash } = createSessionToken()
    await AdminSession.deleteMany({ shop: shopRecord.shop })
    await AdminSession.create({
      tokenHash,
      shop: shopRecord.shop,
      expiresAt: new Date(Date.now() + SESSION_LIFETIME_MS),
    })
    setSessionCookie(res, token)
    const appUrl = new URL(config.frontendUrl)
    appUrl.searchParams.set('shop', shopDomain)
    if (params.get('host')) appUrl.searchParams.set('host', params.get('host'))
    res.redirect(appUrl.toString())
  } catch (error) {
    next(error)
  }
})

router.get('/api/session', requireAdmin, (req, res) => {
  res.json({
    connected: true,
    shop: { domain: req.shop.shop, name: req.shop.name, currencyCode: req.shop.currencyCode },
  })
})

router.post('/api/logout', requireAdmin, async (req, res, next) => {
  try {
    if (req.adminSession) await AdminSession.deleteOne({ _id: req.adminSession._id })
    clearSessionCookie(res)
    res.json({ loggedOut: Boolean(req.adminSession) })
  } catch (error) {
    next(error)
  }
})

router.get('/api/products', requireAdmin, async (req, res) => {
  const cursor = typeof req.query.after === 'string' ? req.query.after : null
  const data = await shopifyGraphql(req.shop.shop, req.shopAccessToken, PRODUCT_QUERY, { after: cursor })
  const connection = data?.products
  res.json({
    products: connection.nodes.map((product) => ({
      id: product.id,
      name: product.title,
      type: product.productType || '—',
      price: product.variants.nodes[0]?.price || '0.00',
      image: product.featuredImage?.url || null,
      enabled: product.metafield?.value === 'true',
    })),
    pageInfo: connection.pageInfo,
  })
})

router.put('/api/products/:productId/quote-enabled', requireAdmin, async (req, res) => {
  validateProductId(req.params.productId)
  if (typeof req.body?.enabled !== 'boolean') {
    throw new HttpError(400, 'enabled must be true or false.')
  }

  const result = await shopifyGraphql(req.shop.shop, req.shopAccessToken, `mutation SetQuoteMetafield($metafields: [MetafieldsSetInput!]!) {
    metafieldsSet(metafields: $metafields) {
      metafields { id value }
      userErrors { field message }
    }
  }`, {
    metafields: [{
      ownerId: req.params.productId,
      namespace: 'quote_app',
      key: 'quote_enabled',
      type: 'boolean',
      value: String(req.body.enabled),
    }],
  })
  const mutation = result?.metafieldsSet
  if (mutation?.userErrors?.length) {
    throw new HttpError(422, mutation.userErrors.map((error) => error.message).join('; '))
  }
  res.json({ productId: req.params.productId, enabled: req.body.enabled })
})

router.get('/api/quotes', requireAdmin, async (req, res) => {
  const [quotes, total] = await Promise.all([
    Quote.find({ shop: req.shop.shop })
      .sort({ createdAt: -1 })
      .limit(50)
      .select('quoteNumber customer items subtotal currencyCode createdAt')
      .lean(),
    Quote.countDocuments({ shop: req.shop.shop }),
  ])
  res.json({ quotes, total })
})

router.get('/api/settings', requireAdmin, (req, res) => {
  res.json({ settings: req.shop.settings })
})

router.patch('/api/settings', requireAdmin, async (req, res) => {
  if (!req.body || typeof req.body !== 'object' || Array.isArray(req.body)) {
    throw new HttpError(400, 'Settings must be sent as a JSON object.')
  }

  const updates = {}
  for (const key of settingsKeys) {
    if (Object.hasOwn(req.body, key)) {
      if (typeof req.body[key] !== 'boolean') throw new HttpError(400, `${key} must be true or false.`)
      updates[`settings.${key}`] = req.body[key]
    }
  }
  if (!Object.keys(updates).length) throw new HttpError(400, 'Provide at least one supported setting.')

  const shop = await Shop.findOneAndUpdate(
    { shop: req.shop.shop },
    { $set: updates },
    { new: true, runValidators: true },
  )
  res.json({ settings: shop.settings })
})

router.post('/api/storefront/quote.pdf', async (req, res) => {
  const params = getSearchParams(req)
  requireShopifyHmac(req, 'signature')
  validateShopifyProxyTimestamp(params)
  const shopDomain = (params.get('shop') || '').toLowerCase()
  if (!isShopDomain(shopDomain)) throw new HttpError(400, 'Shopify proxy did not include a valid store.')

  const { customer, items } = validateQuoteInput(req.body)
  const shop = await Shop.findOne({ shop: shopDomain }).select('+accessToken')
  if (!shop) throw new HttpError(404, 'This store does not have the quote app installed.')

  const accessToken = decryptAccessToken(shop.accessToken)
  const data = await shopifyGraphql(
    shopDomain,
    accessToken,
    QUOTE_VARIANTS_QUERY,
    { ids: items.map((item) => item.variantId) },
  )
  const variants = new Map((data.nodes || []).filter(Boolean).map((variant) => [variant.id, variant]))

  const quoteItems = items.map(({ variantId, quantity }) => {
    const variant = variants.get(variantId)
    if (!variant) throw new HttpError(400, 'A cart product is no longer available.')
    if (variant.product?.metafield?.value !== 'true') {
      throw new HttpError(400, 'Quotes are only available for products enabled by the store.')
    }
    const unitPrice = Number(variant.price)
    if (!Number.isFinite(unitPrice) || unitPrice < 0) {
      throw new HttpError(502, 'Shopify returned an invalid product price.')
    }
    return {
      variantId,
      productId: variant.product.id,
      productTitle: cleanText(variant.product.title, 'Product name', 255, true),
      variantTitle: cleanText(variant.title, 'Variant name', 255),
      quantity,
      unitPrice,
    }
  })
  const currencyCode = data.shop?.currencyCode || shop.currencyCode || 'USD'
  const subtotal = quoteItems.reduce((sum, item) => sum + item.unitPrice * item.quantity, 0)
  const quoteNumber = `Q-${Date.now().toString(36).toUpperCase()}-${crypto.randomBytes(3).toString('hex').toUpperCase()}`
  const quote = {
    shop: shopDomain,
    quoteNumber,
    customer,
    items: quoteItems,
    subtotal,
    currencyCode,
    createdAt: new Date(),
  }
  const pdf = await createQuotePdf(quote, shop.settings)
  await Quote.create(quote)
  res.set({
    'Content-Type': 'application/pdf',
    'Content-Disposition': `attachment; filename="quote-${quoteNumber}.pdf"`,
    'Cache-Control': 'private, no-store',
  })
  res.send(pdf)
})

router.post('/api/webhooks/app-uninstalled', async (req, res) => {
  const shopDomain = verifyWebhookRequest(req)
  await Promise.all([
    Shop.deleteOne({ shop: shopDomain }),
    AdminSession.deleteMany({ shop: shopDomain }),
  ])
  res.sendStatus(200)
})

router.post('/api/webhooks/customers/data_request', (req, res) => {
  verifyWebhookRequest(req)
  res.sendStatus(200)
})

router.post('/api/webhooks/customers/redact', async (req, res) => {
  const shopDomain = verifyWebhookRequest(req)
  const email = cleanText(req.body?.customer?.email, 'Customer email', 254).toLowerCase()
  if (email) await Quote.deleteMany({ shop: shopDomain, 'customer.email': email })
  res.sendStatus(200)
})

router.post('/api/webhooks/shop/redact', async (req, res) => {
  const shopDomain = verifyWebhookRequest(req)
  await Promise.all([
    Shop.deleteOne({ shop: shopDomain }),
    AdminSession.deleteMany({ shop: shopDomain }),
    Quote.deleteMany({ shop: shopDomain }),
  ])
  res.sendStatus(200)
})

module.exports = {
  createQuotePdf,
  requireAdmin,
  router,
  validateQuoteInput,
}
