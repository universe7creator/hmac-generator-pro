const crypto = require('crypto');

module.exports = async (req, res) => {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'POST, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, X-License-Key');

  if (req.method === 'OPTIONS') return res.status(200).end();
  if (req.method !== 'POST') return res.status(405).json({ error: 'Method not allowed' });

  try {
    const { action, algorithm, secret, message, signature } = req.body;

    if (!action || !algorithm || !secret || !message) {
      return res.status(400).json({
        error: 'Missing required fields: action, algorithm, secret, message'
      });
    }

    // Map algorithm names to crypto names
    const algoMap = {
      'SHA-256': 'sha256',
      'SHA-512': 'sha512',
      'SHA-1': 'sha1',
      'MD5': 'md5'
    };

    const cryptoAlgo = algoMap[algorithm];
    if (!cryptoAlgo) {
      return res.status(400).json({
        error: 'Invalid algorithm. Supported: SHA-256, SHA-512, SHA-1, MD5'
      });
    }

    if (action === 'generate') {
      // Generate HMAC signature
      const hmac = crypto.createHmac(cryptoAlgo, secret);
      hmac.update(message);
      const signature = hmac.digest('hex');

      return res.status(200).json({
        success: true,
        algorithm,
        signature,
        length: signature.length
      });
    }

    if (action === 'verify') {
      // Verify HMAC signature
      if (!signature) {
        return res.status(400).json({
          error: 'Missing signature field for verification'
        });
      }

      const hmac = crypto.createHmac(cryptoAlgo, secret);
      hmac.update(message);
      const computed = hmac.digest('hex');

      // Constant-time comparison to prevent timing attacks
      const isValid = crypto.timingSafeEqual(
        Buffer.from(computed, 'hex'),
        Buffer.from(signature, 'hex')
      );

      return res.status(200).json({
        success: true,
        valid: isValid,
        algorithm,
        computed,
        provided: signature
      });
    }

    return res.status(400).json({
      error: 'Invalid action. Supported: generate, verify'
    });

  } catch (error) {
    console.error('HMAC process error:', error);
    return res.status(500).json({
      error: 'Internal server error',
      message: error.message
    });
  }
};
