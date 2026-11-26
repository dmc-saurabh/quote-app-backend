require('dotenv').config()

const express = require('express')
const mongoose = require('mongoose')
const { rateLimit } = require('express-rate-limit')
const { router: apiRouter } = require('./routes/api')

const app = express()
const allowedOrigins = (process.env.ALLOW_ORIGINS || '')
  .split(',')
  .map((origin) => origin.trim())
  .filter(Boolean)

app.disable('x-powered-by')
app.use((req, res, next) => {
  const origin = req.get('origin')
  const isPublicQuote = req.path === '/api/storefront/quote.pdf'

  if (origin && isPublicQuote) {
    res.setHeader('Access-Control-Allow-Origin', '*')
    res.setHeader('Vary', 'Origin')
  } else if (origin && allowedOrigins.length > 0) {
    if (!allowedOrigins.includes('*') && !allowedOrigins.includes(origin)) {
      return res.status(403).json({ error: 'Origin is not allowed.' })
    }

    res.setHeader('Access-Control-Allow-Origin', allowedOrigins.includes('*') ? '*' : origin)
    res.setHeader('Vary', 'Origin')
    res.setHeader('Access-Control-Allow-Credentials', 'true')
  }

  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PUT, PATCH, DELETE, OPTIONS')
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization')

  if (req.method === 'OPTIONS') {
    return res.sendStatus(204)
  }

  next()
})

app.use(express.json({
  limit: '100kb',
  verify: (req, res, buffer) => {
    if (req.path === '/api/webhooks/app-uninstalled') req.rawBody = Buffer.from(buffer)
  },
}))
app.use('/auth', rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 50,
  standardHeaders: true,
  legacyHeaders: false,
}))
app.use('/api', rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 100,
  standardHeaders: true,
  legacyHeaders: false,
}))

app.use('/api/storefront', rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 20,
  standardHeaders: true,
  legacyHeaders: false,
}))

app.get('/api/health', (req, res) => {
  const databaseConnected = mongoose.connection.readyState === 1

  res.status(databaseConnected ? 200 : 503).json({
    status: databaseConnected ? 'ok' : 'unavailable',
    database: databaseConnected ? 'connected' : 'disconnected',
  })
})

app.use(apiRouter)

app.use((req, res) => {
  res.status(404).json({ error: 'Route not found.' })
})

app.use((error, req, res, next) => {
  const statusCode = error.statusCode || error.status || 500
  if (statusCode >= 500) console.error('Request failed:', error.message)

  res.status(statusCode).json({
    error: error.expose || statusCode < 500 ? error.message : 'Internal server error.',
  })
})

function getConfig() {
  const requiredKeys = ['MONGODB_URI', 'SECRETE_KEY', 'ALLOW_ORIGINS']
  const missingKeys = requiredKeys.filter((key) => !process.env[key]?.trim())

  if (missingKeys.length > 0) {
    throw new Error(`Missing required environment variables: ${missingKeys.join(', ')}`)
  }

  if (Buffer.byteLength(process.env.SECRETE_KEY, 'utf8') < 32) {
    throw new Error('SECRETE_KEY must be at least 32 bytes to protect stored Shopify access tokens.')
  }

  const port = Number(process.env.PORT || 5000)
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error('PORT must be an integer between 1 and 65535.')
  }

  const allowedOrigins = (process.env.ALLOW_ORIGINS || '')
    .split(',')
    .map((origin) => origin.trim())
    .filter(Boolean)

  if (allowedOrigins.length === 0) {
    throw new Error('ALLOW_ORIGINS must contain at least one frontend origin.')
  }
  if (allowedOrigins.includes('*')) {
    throw new Error('ALLOW_ORIGINS must list explicit frontend origins; wildcard origins are not supported.')
  }
  for (const origin of allowedOrigins) {
    let parsedOrigin
    try {
      parsedOrigin = new URL(origin)
    } catch {
      throw new Error(`ALLOW_ORIGINS contains an invalid origin: ${origin}`)
    }
    if (!['http:', 'https:'].includes(parsedOrigin.protocol) || parsedOrigin.origin !== origin) {
      throw new Error(`ALLOW_ORIGINS entries must be origins without paths: ${origin}`)
    }
  }

  const frontendOrigin = new URL(process.env.FRONTEND_URL || 'http://localhost:5173').origin
  if (!allowedOrigins.includes(frontendOrigin)) {
    throw new Error('ALLOW_ORIGINS must include the FRONTEND_URL origin.')
  }

  return { mongoUri: process.env.MONGODB_URI, port }
}

async function startServer() {
  const { mongoUri, port } = getConfig()
  await mongoose.connect(mongoUri, { serverSelectionTimeoutMS: 10000 })

  return new Promise((resolve, reject) => {
    const server = app.listen(port, () => {
      console.info(`Quote app API listening on port ${port}`)
      resolve(server)
    })
    server.once('error', reject)
  })
}

if (require.main === module) {
  startServer()
    .then((server) => {
      const shutdown = (signal) => {
        console.info(`${signal} received; closing the API server.`)
        server.close((error) => {
          if (error) {
            console.error('Failed to close the API server:', error)
            process.exitCode = 1
          }
          mongoose.disconnect().catch((disconnectError) => {
            console.error('Failed to disconnect from MongoDB:', disconnectError)
            process.exitCode = 1
          })
        })
      }

      process.once('SIGINT', () => shutdown('SIGINT'))
      process.once('SIGTERM', () => shutdown('SIGTERM'))
    })
    .catch((error) => {
      console.error('Unable to start the quote app API:', error.message)
      process.exitCode = 1
    })
}

module.exports = { app, startServer }