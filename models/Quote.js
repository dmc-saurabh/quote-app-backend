const mongoose = require('mongoose')

const quoteItemSchema = new mongoose.Schema({
  variantId: { type: String, required: true },
  productId: { type: String, required: true },
  productTitle: { type: String, required: true },
  variantTitle: { type: String, default: '' },
  quantity: { type: Number, required: true },
  unitPrice: { type: Number, required: true },
}, { _id: false })

const quoteSchema = new mongoose.Schema({
  shop: { type: String, required: true, index: true },
  quoteNumber: { type: String, required: true, unique: true },
  customer: {
    name: { type: String, required: true },
    email: { type: String, required: true },
    company: { type: String, default: '' },
  },
  items: { type: [quoteItemSchema], required: true },
  subtotal: { type: Number, required: true },
  currencyCode: { type: String, required: true },
}, { timestamps: true })

module.exports = mongoose.models.Quote || mongoose.model('Quote', quoteSchema)
