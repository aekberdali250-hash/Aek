# BOR SHOP — Full starter project

Arabic-first bilingual ecommerce storefront (Arabic/French/English), Express API, PostgreSQL database, admin tools, orders, cart, and AdGem v3 signed postback receiver.

## What is included
- Responsive web storefront / installable PWA
- Capacitor Android wrapper configuration
- Customer registration and login
- Product catalog, search, categories, stock checks and cart
- Order placement, cash on delivery, order history
- Admin product creation, order list and order status updates
- AdGem v3 POST callback with HMAC-SHA256 signature verification and conversion de-duplication
- Render deployment blueprint

## Requirements
- Node.js 20+
- PostgreSQL database
- HTTPS deployment for production and AdGem postbacks

## Run locally
1. Create a PostgreSQL database.
2. Copy `.env.example` to `.env`.
3. Fill in `DATABASE_URL`, `JWT_SECRET`, `ADMIN_EMAIL`, and `ADMIN_PASSWORD`.
4. Run:

```bash
npm install
npm start
```

5. Open http://localhost:3000

The database tables and initial sample products are created automatically. The admin user is created on first start when `ADMIN_EMAIL` and `ADMIN_PASSWORD` are set.

## Deploy to Render
1. Push this folder to a NEW GitHub repository. Do not overwrite the old BOR Reward App repository.
2. Create a PostgreSQL database on Render.
3. Create a Web Service from the new repository. `render.yaml` contains the service blueprint.
4. Set `DATABASE_URL`, `ADMIN_EMAIL`, `ADMIN_PASSWORD`, and all AdGem variables in the Render environment.
5. Set a unique long random `JWT_SECRET`.
6. Deploy and check `/api/health`.

## AdGem setup
The receiver endpoint is:

`https://YOUR-DOMAIN/postbacks/adgem/v3`

In the AdGem publisher dashboard:
1. Select the correct approved Property/App.
2. Select Server Postback v3 / POST.
3. Paste the endpoint above as Postback URL.
4. Copy the Postback Key into `ADGEM_POSTBACK_KEY` in Render. Keep it secret.
5. Put the matching App ID in `ADGEM_APP_ID`.
6. Put the approved Web Arcade direct link in `ADGEM_WALL_URL`.
7. Redeploy and test using AdGem's supported test flow.

The server verifies the `Signature` header against the exact raw JSON request body using HMAC-SHA256. It uses `conversion_id` to avoid duplicate point credits. `player_id` must be the BOR SHOP account numeric ID. The app uses the authenticated user's ID as the AdGem player ID.

Important: AdGem must approve the property and make offers available for the target country/platform. This code cannot bypass approval or create offers where AdGem has no inventory.

## Payment gateway
Cash on delivery is implemented. The online option is safely disabled until you integrate a real payment provider that supports your merchant country and currency. Do not collect or store card numbers in this app. Add provider checkout creation and signed payment webhooks before enabling it.

## Before production
- Use a strong unique JWT secret and strong admin password.
- Configure HTTPS, database backups, monitoring and privacy/terms pages.
- Add rate limiting, email verification, password reset, CSRF protections appropriate to your deployment, and order notifications.
- Review consumer protection, tax, shipping, privacy and payment requirements in every target country.
- Replace sample product photos and sample catalog data with products you are authorized to sell.
- Test stock locking, duplicate postbacks and admin access before accepting real orders.

## Current scope / honest limitations
This is a runnable full-stack starter, not a finished regulated payment integration or an already approved AdGem property. The Android wrapper requires Android Studio to build the APK. International shipping, live currency conversion, card payment and provider-specific AdGem Arcade setup depend on external accounts and credentials.
