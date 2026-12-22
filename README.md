# Road Trip Vault

Mobile-first, light/dark-theme encrypted itinerary PWA. The app reads and stores the complete trip object defined by the local `seed.js`: itinerary entries and stops, bookings, attractions, events, unresolved items, and sources. After unlocking, a Windows Phone-inspired day pivot presents a route-led itinerary with driving distance/time, stops, that night's stay, attractions, and events. Cards show practical details only; prices and trip sources are not displayed. Unresolved items remain in the encrypted data and JSON editor but are not shown in the trip view. Editing opens in its own view.

## Create and edit the encrypted vault

1. Keep `seed.js` on your local computer only. It contains private booking information and is excluded by `.gitignore`; never commit or push it.
2. In a terminal inside this folder run `python -m http.server 8000` and open `http://localhost:8000` (not a `file://` URL).
3. Enter a unique password with at least 16 characters and choose **Create encrypted itinerary**. This loads the local seed, encrypts the complete trip object, and downloads `vault.json`.
4. Unlock the vault, choose **Edit data**, and edit the trip JSON. **Save on this device** keeps the changes locally; **Reset to original** restores the last decrypted vault. **Encrypt & download vault** creates an encrypted, incremented revision to copy here as `vault.json`.
5. Commit and push the PWA files and encrypted `vault.json`, but not `seed.js`:

```sh
git add index.html style.css app.js sw.js manifest.webmanifest README.md .gitignore .github/workflows/deploy-pages.yml vault.json
git commit -m "Deploy itinerary to GitHub Pages"
git push origin main
```

If `seed.js` was already tracked by Git, `.gitignore` alone will not stop it from being committed. Remove it from the Git index while keeping the local file with `git rm --cached seed.js`, then verify it is absent from the commit. If plaintext booking information was previously pushed, removing the file from the latest commit is not enough; treat those credentials as exposed and take appropriate steps to replace them.

GitHub Pages is public. The published app can unlock the encrypted `vault.json`; it does not need the plaintext `seed.js`. Creating a fresh vault requires the local seed, so do that on your computer before publishing.

## Publish on GitHub Pages

The workflow in `.github/workflows/deploy-pages.yml` deploys the PWA on pushes to `main`. Before the first deployment:

1. Create `vault.json` locally using the steps above. The workflow stops if the encrypted vault is missing or has an unsupported format.
2. In the repository, open **Settings → Pages** and set **Source** to **GitHub Actions**.
3. Commit and push the site files and encrypted `vault.json` to `main`. Follow the workflow under **Actions**; after it succeeds, the site is available at `https://stwolny.github.io/roadtripapp/`.

The workflow publishes only `index.html`, `style.css`, `app.js`, `sw.js`, `manifest.webmanifest`, and `vault.json`. It never publishes `seed.js`. The **Create encrypted itinerary** button is available only on local loopback addresses; use the local app to create or replace the vault. On GitHub Pages, unlock the published vault or import another encrypted vault.

## Security and offline limitations

- PBKDF2-HMAC-SHA256 (600,000 iterations, random 16-byte salt) derives a key; AES-256-GCM with a fresh 12-byte IV encrypts the entire trip object. The password is not stored.
- After the first successful unlock, the encrypted vault, original decrypted data, and local working copy are stored in this browser's `localStorage`. The decrypted itinerary is plaintext at rest and is accessible to anyone using this browser profile and same-origin scripts. Locking does not erase the local copy; clear this site's browser storage to remove it.
- The app opens the saved working copy without asking for the password again. Saving edits locally persists them across reloads. **Reset to original** discards local edits and restores the last decrypted vault; loading a different published revision requires its password and confirms before replacing local edits.
- Encrypted vaults carry a `revision` separate from the encryption-format `version`. The app detects changed published vaults by revision and fingerprint. If a locally exported revision is later published, the app recognizes it and advances the original-data baseline while preserving any subsequent local edits.
- The plaintext seed exists only on your local computer. Do not publish it. The service worker does not cache it.
- Encrypted `vault.json` is publicly downloadable and can be attacked by offline password guessing. Use a strong, unique password. There is no server-side authentication or password recovery.
- Local changes are stored only in this browser profile until exported. Copy the downloaded encrypted `vault.json` into the repository before committing. Keep a separate backup and store the password in a password manager.
- The service worker caches the app shell and encrypted vault. Offline operation depends on browser cache retention and is not guaranteed indefinitely, especially on mobile.
- When unlocked, private details are present in browser memory and visible on screen.

## Test checklist

- Create a vault locally, unlock once, reload and verify the saved itinerary opens without a password. Edit JSON, save locally, reload, and confirm the edits persist; reset to original and confirm they revert. Export an encrypted revision, publish it, and verify another browser profile detects it and requires the password before loading it. Prices, sources, and unresolved items should not appear in the trip view.
- Invalid JSON and an unsupported data shape are rejected without downloading a vault.
- Wrong password fails; plaintext booking information does not appear in `vault.json`.
- iOS Safari and Android Chrome: install, unlock, switch system theme, and test offline after an online visit.
