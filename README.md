# cloudflare-guest-pass
Uniquely fingerprint visitors to detect scraping bot swarms that steal and share cookies to bypass other bot-detection filters.

To complete deployment, go to Worker's Settings > Variables and Secrets, click Add, select Secret, name it HMAC_SECRET, and paste a random 32-byte secret key.
