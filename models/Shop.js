const mongoose = require('mongoose')

const shopSchema = new mongoose.Schema({
  shop: { type: String, required: true, unique: true, index: true },
  accessToken: { type: String, required: true, select: false },
  name: { type: String, default: '' },
  currencyCode: { type: String, default: 'USD' },
  installedAt: { type: Date, default: Date.now },
  settings: {
    customerDetails: { type: Boolean, default: true },
    prices: { type: Boolean, default: true },
  },
}, { timestamps: true })

module.exports = mongoose.models.Shop || mongoose.model('Shop', shopSchema)
