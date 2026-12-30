# Changelog

## [1.6.1] - 2026-12-30

### Fixed

- Fetching the signing keys now allows 10 seconds to connect and 10 seconds to read. The
  previous 500 ms limits made ID token checks fail on slow mobile networks.
- `verifyToken` works again as soon as the network returns. Failed key fetches no longer
  block the next ones.
- `verifyToken` and `refreshTokens` report every failed key fetch as `network_error`, never
  as an invalid token.
- `refreshTokens` loads the signing keys before it spends the refresh token, so a failed key
  download no longer loses the session.
- A code exchange or refresh is never sent twice when the connection drops midway.
- A JSON `null` in a token or user info response is read as absent, not as the text `null`.

### Changed

- The `register(caller, lifecycleOwner)` documentation says how to host sign-in from a Fragment.
- Updated Nimbus JOSE + JWT to 10.10.

## [1.6.0] - 2026-08-18

Initial release.
