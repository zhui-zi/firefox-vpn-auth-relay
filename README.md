# Firefox VPN Auth Relay

Serverless relay for the signed-in Firefox Android built-in VPN activation and renewal APIs.

## Deployment

Requires Node.js 22 or later and a Cloudflare account.

```sh
npm ci
npm test
npx wrangler login
npm run deploy
```

Wrangler prints the HTTPS URL after deployment. Use that URL as the relay endpoint. If the `workers.dev` hostname is unreachable from your network, bind your own custom domain in Cloudflare and use its HTTPS root URL.

`wrangler.toml` defines the Worker name, US placement hint and rate limit. Select an unused rate-limit namespace ID if the default conflicts with another Worker in your account. Placement is a regional hint, not a fixed egress IP.

## Firefox Android

1. Open `chrome://geckoview/content/config.xhtml` in Firefox. Keep the complete `chrome://` prefix when pasting.
2. Find `browser.ipProtection.guardian.endpoint`.
3. Set its string value to your relay's HTTPS root URL, including the trailing slash.
4. Close Firefox completely and reopen it.
5. Disable other proxy extensions, then enable the built-in VPN.

Reset the preference to `https://vpn.mozilla.org/` to restore the Mozilla endpoint.

## API

| Path | Methods |
| --- | --- |
| `/api/v1/fpn/token` | GET, HEAD |
| `/api/v1/fpn/status` | GET |
| `/api/v1/fpn/activate` | POST |

Each request requires the Mozilla Bearer token supplied by Firefox. The relay connects only to `vpn.mozilla.org:443` over TLS, forwards account and quota responses, and applies 30 requests per minute per client IP at each Cloudflare location. Request bodies, query strings and other paths are rejected.

The Worker receives short-lived Mozilla tokens for forwarding. Application logs, caching and persistent token storage are disabled. Firefox passwords and account login pages are not handled by this service. Cloudflare processes the HTTPS requests.

The relay covers the Guardian APIs. Android account-token acquisition, server-list downloads and VPN data connections remain separate network paths. The Cloudflare domain must be reachable from the phone. Mozilla account eligibility and quota checks still apply.

## License

[MITNC-1.0](LICENSE). This project is independent of Mozilla and Cloudflare.
