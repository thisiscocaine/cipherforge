/*
 * Set API_BASE to the deployed CipherForge Worker URL.
 * Production should use a custom API domain on the same site as the frontend.
 * Never place API secrets, admin handles, or signing keys in this file.
 */
window.CIPHERFORGE = {
  API_BASE: 'https://api.example.com',
  BRAND: 'CipherForge',
  VERSION: '1.1.0'
};
